// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use super::*;

const UART_DEV: &str = "/sys/devices/platform/soc@0/9c0000.geniqup/984000.serial";
const UART_PORT: &str =
    "/sys/devices/platform/soc@0/9c0000.geniqup/984000.serial/984000.serial:0/984000.serial:0.0";
const UART_TTY: &str = "/sys/devices/platform/soc@0/9c0000.geniqup/984000.serial/984000.serial:0/984000.serial:0.0/tty/ttyHS1";

const SPI_CTRL: &str = "/sys/devices/platform/soc@0/8c0000.geniqup/894000.spi";
const SPI_DEV: &str =
    "/sys/devices/platform/soc@0/8c0000.geniqup/894000.spi/spi_master/spi0/spi0.0";
const SPIDEV_DIR: &str =
    "/sys/devices/platform/soc@0/8c0000.geniqup/894000.spi/spi_master/spi0/spi0.0/spidev/spidev0.0";

const CAMSS_DEV: &str = "/sys/devices/platform/soc@0/ac6a000.camss";
const VENUS_DEV: &str = "/sys/devices/platform/soc@0/aa00000.video-codec";
const SLPI_DEV: &str = "/sys/devices/platform/soc@0/5c00000.remoteproc";
const SLPI_RP: &str = "/sys/devices/platform/soc@0/5c00000.remoteproc/remoteproc/remoteproc2";
const SLPI_RPMSG: &str = "/sys/devices/platform/soc@0/5c00000.remoteproc/remoteproc/remoteproc2/5c00000.remoteproc:glink-edge/5c00000.remoteproc:glink-edge.fastrpcglink-apps-dsp.-1.-1";

fn under(base: &Path, path: &str) -> std::path::PathBuf {
    base.join(path.trim_start_matches('/'))
}

fn link(base: &Path, name: &str, to: &str) {
    let path = under(base, name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    symlink(to, path).unwrap();
}

fn put_bytes(base: &Path, name: &str, contents: &[u8]) {
    let path = under(base, name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

fn put(base: &Path, name: &str, contents: &str) {
    put_bytes(base, name, contents.as_bytes());
}

fn bind_bus(base: &Path, dev: &str, bus: &str, drv: &str) {
    let name = dev.rsplit('/').next().unwrap();
    fs::create_dir_all(under(base, dev)).unwrap();
    let drv_dir = format!("{bus}/drivers/{drv}");
    fs::create_dir_all(under(base, &drv_dir)).unwrap();
    link(base, &format!("{bus}/devices/{name}"), dev);
    link(base, &format!("{dev}/subsystem"), bus);
    link(base, &format!("{dev}/driver"), &drv_dir);
}

fn fixture(base: &Path) {
    // GD32 UART1 (serial1 -> 984000.serial, Linux 7.2 serial-base hierarchy, dynamic major 240:1)
    put_bytes(
        base,
        &format!("{DT_BASE}/aliases/serial1"),
        b"/soc@0/geniqup@9c0000/serial@984000\0",
    );
    put_bytes(base, &format!("{UART_OF}/compatible"), b"qcom,geni-uart\0");
    bind_bus(base, UART_DEV, PLATFORM, "qcom_geni_serial");
    link(base, &format!("{UART_DEV}/of_node"), UART_OF);
    fs::create_dir_all(under(base, SERIAL_BASE_BUS)).unwrap();
    fs::create_dir_all(under(base, UART_PORT)).unwrap();
    link(base, &format!("{UART_PORT}/subsystem"), SERIAL_BASE_BUS);
    put(base, &format!("{UART_TTY}/dev"), "240:1\n");
    link(base, &format!("{UART_TTY}/device"), UART_PORT);
    link(base, &format!("{TTY_CLASS}/ttyHS1"), UART_TTY);
    link(base, "/sys/dev/char/240:1", UART_TTY);
    put(base, "/dev/ttyHS1", "");

    // nRF52832 station SPI (spi0 & spi19 coexisting aliases -> 894000.spi -> spi0.0 -> spidev0.0, 153:3)
    put_bytes(
        base,
        &format!("{DT_BASE}/aliases/spi0"),
        b"/soc@0/geniqup@8c0000/spi@894000\0",
    );
    put_bytes(
        base,
        &format!("{DT_BASE}/aliases/spi19"),
        b"/soc@0/geniqup@8c0000/spi@894000\0",
    );
    put_bytes(base, &format!("{SPI_OF}/compatible"), b"qcom,geni-spi\0");
    put_bytes(base, &format!("{SPI_OF}/status"), b"okay\0");
    let station_of = format!("{SPI_OF}/station@0");
    put_bytes(base, &format!("{station_of}/compatible"), b"linux,spidev\0");
    put_bytes(base, &format!("{station_of}/reg"), &0_u32.to_be_bytes());
    bind_bus(base, SPI_CTRL, PLATFORM, "geni_spi");
    link(base, &format!("{SPI_CTRL}/of_node"), SPI_OF);
    bind_bus(base, SPI_DEV, SPI_BUS, "spidev");
    link(base, &format!("{SPI_DEV}/of_node"), &station_of);
    put(base, &format!("{SPIDEV_DIR}/dev"), "153:3\n");
    link(base, &format!("{SPIDEV_DIR}/device"), SPI_DEV);
    link(base, &format!("{SPIDEV_CLASS}/spidev0.0"), SPIDEV_DIR);
    link(base, "/sys/dev/char/153:3", SPIDEV_DIR);
    put(base, "/dev/spidev0.0", "");

    // CAMSS + Venus decoy + 4x OV7251 sensors
    put_bytes(
        base,
        &format!("{CAMSS_OF}/compatible"),
        b"qcom,sm8250-camss\0",
    );
    put_bytes(base, &format!("{CAMSS_OF}/status"), b"okay\0");
    bind_bus(base, CAMSS_DEV, PLATFORM, "qcom-camss");
    link(base, &format!("{CAMSS_DEV}/of_node"), CAMSS_OF);
    for index in 0..4_u32 {
        let vname = format!("video{}", index + 2);
        let vdir = format!("{CAMSS_DEV}/video4linux/{vname}");
        let minor = index + 2;
        put(base, &format!("{vdir}/dev"), &format!("81:{minor}\n"));
        link(base, &format!("{vdir}/device"), CAMSS_DEV);
        link(base, &format!("{VIDEO_CLASS}/{vname}"), &vdir);
        link(base, &format!("/sys/dev/char/81:{minor}"), &vdir);
        put(base, &format!("/dev/{vname}"), "");
    }
    // Venus video0/video1 present on real PICO 4; must be ignored, never counted as CAMSS.
    bind_bus(base, VENUS_DEV, PLATFORM, "qcom-venus");
    for index in 0..2_u32 {
        let vname = format!("video{index}");
        let vdir = format!("{VENUS_DEV}/video4linux/{vname}");
        put(base, &format!("{vdir}/dev"), &format!("81:{index}\n"));
        link(base, &format!("{vdir}/device"), VENUS_DEV);
        link(base, &format!("{VIDEO_CLASS}/{vname}"), &vdir);
        link(base, &format!("/sys/dev/char/81:{index}"), &vdir);
        put(base, &format!("/dev/{vname}"), "");
    }
    // CAMSS media1 (dynamic major 241, minor 1, child of ac6a000.camss on /sys/bus/media/devices)
    let media_dir = format!("{CAMSS_DEV}/media1");
    put(base, &format!("{media_dir}/dev"), "241:1\n");
    link(base, &format!("{MEDIA_BUS}/devices/media1"), &media_dir);
    link(base, "/sys/dev/char/241:1", &media_dir);
    put(base, "/dev/media1", "");

    // 4x OV7251 sensors bound to pico4-ov7251 with v4l-subdev10..13
    for slot in 0..4_u32 {
        let cam_of = format!("{DT_BASE}/camera-{slot}");
        let cam_dev = format!("/sys/devices/platform/camera-{slot}");
        put_bytes(
            base,
            &format!("{cam_of}/compatible"),
            b"pico,phoenix-ov7251\0",
        );
        put_bytes(
            base,
            &format!("{cam_of}/pico,camera-slot"),
            &slot.to_be_bytes(),
        );
        bind_bus(base, &cam_dev, PLATFORM, "pico4-ov7251");
        link(base, &format!("{cam_dev}/of_node"), &cam_of);
        let subdev = format!("v4l-subdev{}", slot + 10);
        let sdir = format!("{cam_dev}/video4linux/{subdev}");
        let minor = slot + 10;
        put(base, &format!("{sdir}/dev"), &format!("81:{minor}\n"));
        link(base, &format!("{sdir}/device"), &cam_dev);
        link(base, &format!("{VIDEO_CLASS}/{subdev}"), &sdir);
        link(base, &format!("/sys/dev/char/81:{minor}"), &sdir);
    }

    // SLPI 5c00000.remoteproc (remoteproc2) + FastRPC SDSP rpmsg + virtual misc fastrpc-sdsp (10:122)
    put_bytes(
        base,
        &format!("{SLPI_OF}/compatible"),
        b"qcom,sm8250-slpi-pas\0",
    );
    put_bytes(base, &format!("{SLPI_OF}/status"), b"okay\0");
    bind_bus(base, SLPI_DEV, PLATFORM, "qcom_q6v5_pas");
    link(base, &format!("{SLPI_DEV}/of_node"), SLPI_OF);
    put(base, &format!("{SLPI_RP}/name"), "slpi\n");
    put(base, &format!("{SLPI_RP}/state"), "running\n");
    put(base, &format!("{SLPI_RP}/recovery"), "enabled\n");
    link(base, &format!("{SLPI_RP}/device"), SLPI_DEV);
    link(base, &format!("{RPROC_CLASS}/remoteproc2"), SLPI_RP);

    put_bytes(
        base,
        &format!("{FASTRPC_SDSP_OF}/compatible"),
        b"qcom,fastrpc\0",
    );
    put_bytes(base, &format!("{FASTRPC_SDSP_OF}/label"), b"sdsp\0");
    put_bytes(
        base,
        &format!("{FASTRPC_SDSP_OF}/qcom,non-secure-domain"),
        b"",
    );
    bind_bus(base, SLPI_RPMSG, RPMSG_BUS, "qcom,fastrpc");
    link(base, &format!("{SLPI_RPMSG}/of_node"), FASTRPC_SDSP_OF);

    put(base, &format!("{FASTRPC_VIRTUAL}/dev"), "10:122\n");
    link(base, &format!("{MISC_CLASS}/fastrpc-sdsp"), FASTRPC_VIRTUAL);
    link(base, "/sys/dev/char/10:122", FASTRPC_VIRTUAL);
    put(base, "/dev/fastrpc-sdsp", "");
}

fn make_node(major: u32, minor: u32) -> Node {
    Node {
        number: DevNumber { major, minor },
        inode: (1, (u64::from(major) << 16) | u64::from(minor)),
        mode: 0o20660,
        owner: (1000, 1000),
        changed: (1, 0),
    }
}

fn synth(path: &str, _access: Option<Access>) -> Result<Node, String> {
    let (maj, min) = match path {
        "/dev/ttyHS1" => (240, 1),
        "/dev/spidev0.0" => (153, 3),
        "/dev/video2" => (81, 2),
        "/dev/video3" => (81, 3),
        "/dev/video4" => (81, 4),
        "/dev/video5" => (81, 5),
        "/dev/media1" => (241, 1),
        "/dev/fastrpc-sdsp" => (10, 122),
        _ => return Err(format!("no synthetic node for {path}")),
    };
    Ok(make_node(maj, min))
}

#[test]
fn correlates_phoenix_uart_spi_camss_ov7251_and_slpi_with_dynamic_minors() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path());
    let root = Root::open(temp.path()).unwrap();

    assert_eq!(
        correlate_uart(&root, true, &synth).unwrap(),
        DevNumber {
            major: 240,
            minor: 1
        }
    );
    assert_eq!(
        correlate_station_spi(&root, &synth).unwrap(),
        DevNumber {
            major: 153,
            minor: 3
        }
    );
    let mut errors = Vec::new();
    let camss_ev = correlate_camss(
        &root,
        &|path, _| Ok(synth(path, Some(RW)).ok()),
        &synth,
        &mut errors,
    )
    .unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(camss_ev.video_count, 4);
    assert_eq!(camss_ev.media_name, "media1");
    assert_eq!(
        camss_ev.media_number,
        DevNumber {
            major: 241,
            minor: 1
        }
    );

    let slpi_ev = correlate_slpi(&root, &synth, &mut errors).unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(slpi_ev.rproc_name, "remoteproc2");
    assert_eq!(
        slpi_ev.fastrpc,
        DevNumber {
            major: 10,
            minor: 122
        }
    );
}

#[test]
fn uart_accepts_hsuart1_fallback_alias_and_direct_parent_layout() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path());
    fs::remove_file(under(temp.path(), &format!("{DT_BASE}/aliases/serial1"))).unwrap();
    put_bytes(
        temp.path(),
        &format!("{DT_BASE}/aliases/hsuart1"),
        b"/soc@0/geniqup@9c0000/serial@984000\0",
    );
    let direct_tty = format!("{UART_DEV}/tty/ttyHS1");
    put(temp.path(), &format!("{direct_tty}/dev"), "240:1\n");
    link(temp.path(), &format!("{direct_tty}/device"), UART_DEV);
    fs::remove_file(under(temp.path(), &format!("{TTY_CLASS}/ttyHS1"))).unwrap();
    link(temp.path(), &format!("{TTY_CLASS}/ttyHS1"), &direct_tty);
    fs::remove_file(under(temp.path(), "/sys/dev/char/240:1")).unwrap();
    link(temp.path(), "/sys/dev/char/240:1", &direct_tty);

    let root = Root::open(temp.path()).unwrap();
    assert_eq!(
        correlate_uart(&root, false, &synth).unwrap(),
        DevNumber {
            major: 240,
            minor: 1
        }
    );
}

#[test]
fn real_kernel_observer_refuses_regular_files_fifos_and_symlinks_without_blocking() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path());
    let root = Root::open(temp.path()).unwrap();

    assert!(
        uart(&root, false)
            .unwrap_err()
            .contains("not a character device")
    );
    assert!(
        station_spi(&root)
            .unwrap_err()
            .contains("not a character device")
    );

    let mut slpi_errs = Vec::new();
    assert!(slpi(&root, &mut slpi_errs).is_none());
    assert!(
        slpi_errs
            .iter()
            .any(|e| e.contains("/dev/fastrpc-sdsp is not a character device")),
        "{slpi_errs:?}"
    );

    let mut camss_errs = Vec::new();
    assert!(camss(&root, &mut camss_errs).is_none());
    assert!(
        camss_errs
            .iter()
            .any(|e| e.contains("is not a character device")),
        "{camss_errs:?}"
    );

    // FIFO at /dev/ttyHS1 must fail closed immediately without blocking.
    let tty = under(temp.path(), "/dev/ttyHS1");
    fs::remove_file(&tty).unwrap();
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &tty,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    assert!(
        uart(&root, false)
            .unwrap_err()
            .contains("not a character device")
    );

    // Symlink at /dev/spidev0.0 must be refused.
    let spi = under(temp.path(), "/dev/spidev0.0");
    fs::remove_file(&spi).unwrap();
    link(temp.path(), "/dev/spidev0.0", "/dev/ttyHS1");
    assert!(station_spi(&root).unwrap_err().contains("refusing symlink"));
}

#[test]
fn refuses_venus_substitution_missing_ov7251_sensor_and_duplicate_minors() {
    // 1. Removing one CAMSS video node fails even though Venus video0/video1 are present.
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path());
    fs::remove_file(under(temp.path(), &format!("{VIDEO_CLASS}/video5"))).unwrap();
    let root = Root::open(temp.path()).unwrap();
    let mut errors = Vec::new();
    assert!(
        correlate_camss(
            &root,
            &|path, _| Ok(synth(path, Some(RW)).ok()),
            &synth,
            &mut errors
        )
        .is_none()
    );
    assert!(
        errors.iter().any(|e| e.contains("found 3")),
        "expected CAMSS count 3 excluding Venus, got {errors:?}"
    );

    // 2. Unbound OV7251 slot 3 fails even with 4 CAMSS video nodes and media1 intact.
    let temp2 = tempfile::tempdir().unwrap();
    fixture(temp2.path());
    fs::remove_file(under(temp2.path(), "/sys/devices/platform/camera-3/driver")).unwrap();
    let root2 = Root::open(temp2.path()).unwrap();
    let mut errors2 = Vec::new();
    assert!(
        correlate_camss(
            &root2,
            &|path, _| Ok(synth(path, Some(RW)).ok()),
            &synth,
            &mut errors2
        )
        .is_none()
    );
    assert!(
        errors2
            .iter()
            .any(|e| e.contains("pico4-ov7251") || e.contains("driver")),
        "{errors2:?}"
    );

    // 3. Missing v4l-subdev for bound OV7251 slot 2 fails.
    let temp3 = tempfile::tempdir().unwrap();
    fixture(temp3.path());
    fs::remove_file(under(temp3.path(), &format!("{VIDEO_CLASS}/v4l-subdev12"))).unwrap();
    let root3 = Root::open(temp3.path()).unwrap();
    let mut errors3 = Vec::new();
    assert!(
        correlate_camss(
            &root3,
            &|path, _| Ok(synth(path, Some(RW)).ok()),
            &synth,
            &mut errors3
        )
        .is_none()
    );
    assert!(
        errors3
            .iter()
            .any(|e| e.contains("missing registered v4l-subdev: 2")),
        "{errors3:?}"
    );

    // 4. Duplicate DT slot claim makes OV7251 ambiguous.
    let temp4 = tempfile::tempdir().unwrap();
    fixture(temp4.path());
    put_bytes(
        temp4.path(),
        &format!("{DT_BASE}/camera-extra/compatible"),
        b"pico,phoenix-ov7251\0",
    );
    put_bytes(
        temp4.path(),
        &format!("{DT_BASE}/camera-extra/pico,camera-slot"),
        &1_u32.to_be_bytes(),
    );
    let root4 = Root::open(temp4.path()).unwrap();
    let mut errors4 = Vec::new();
    assert!(
        correlate_camss(
            &root4,
            &|path, _| Ok(synth(path, Some(RW)).ok()),
            &synth,
            &mut errors4
        )
        .is_none()
    );
    assert!(
        errors4.iter().any(|e| e.contains("ambiguous")),
        "{errors4:?}"
    );
}

#[test]
fn refuses_slpi_disabled_recovery_wrong_fastrpc_or_missing_rpmsg_binding() {
    // 1. recovery=disabled fails cleanly even when state=running.
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path());
    put(temp.path(), &format!("{SLPI_RP}/recovery"), "disabled\n");
    let root = Root::open(temp.path()).unwrap();
    let mut errors = Vec::new();
    assert!(correlate_slpi(&root, &synth, &mut errors).is_none());
    assert!(
        errors
            .iter()
            .any(|e| e.contains("SLPI remoteproc recovery is 'disabled'")),
        "{errors:?}"
    );

    // 2. Missing rpmsg FastRPC channel fails even when /dev/fastrpc-sdsp exists.
    let temp2 = tempfile::tempdir().unwrap();
    fixture(temp2.path());
    fs::remove_file(under(
        temp2.path(),
        &format!("{RPMSG_BUS}/devices/5c00000.remoteproc:glink-edge.fastrpcglink-apps-dsp.-1.-1"),
    ))
    .unwrap();
    let root2 = Root::open(temp2.path()).unwrap();
    let mut errors2 = Vec::new();
    assert!(correlate_slpi(&root2, &synth, &mut errors2).is_none());
    assert!(
        errors2.iter().any(|e| e.contains("qcom,fastrpc rpmsg")),
        "{errors2:?}"
    );

    // 3. Mismatched /dev/fastrpc-sdsp st_rdev fails.
    let temp3 = tempfile::tempdir().unwrap();
    fixture(temp3.path());
    let root3 = Root::open(temp3.path()).unwrap();
    let mut errors3 = Vec::new();
    assert!(correlate_slpi(&root3, &|_, _| Ok(make_node(10, 123)), &mut errors3).is_none());
    assert!(
        errors3
            .iter()
            .any(|e| e.contains("/dev/fastrpc-sdsp: device number does not match")),
        "{errors3:?}"
    );
}

#[test]
fn refuses_metadata_changes_during_inspection_and_wrong_aliases() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path());
    let root = Root::open(temp.path()).unwrap();

    let count = Cell::new(0);
    let err = correlate_uart(&root, false, &|path, access| {
        let mut node = synth(path, access)?;
        count.set(count.get() + 1);
        if count.get() == 2 {
            node.mode ^= 0o020;
        }
        Ok(node)
    })
    .unwrap_err();
    assert!(err.contains("metadata changed"), "{err}");

    // Pointing serial1 alias at Bluetooth serial@998000 must fail.
    put_bytes(
        temp.path(),
        &format!("{DT_BASE}/soc@0/geniqup@9c0000/serial@998000/compatible"),
        b"qcom,geni-uart\0",
    );
    put_bytes(
        temp.path(),
        &format!("{DT_BASE}/aliases/serial1"),
        b"/soc@0/geniqup@9c0000/serial@998000\0",
    );
    let err = correlate_uart(&root, false, &synth).unwrap_err();
    assert!(err.contains("aliases/serial1"), "{err}");

    // Wrong SPI driver name fails.
    fs::remove_file(under(temp.path(), &format!("{SPI_CTRL}/driver"))).unwrap();
    let wrong = format!("{PLATFORM}/drivers/spi_geni_qcom");
    fs::create_dir_all(under(temp.path(), &wrong)).unwrap();
    link(temp.path(), &format!("{SPI_CTRL}/driver"), &wrong);
    let err = correlate_station_spi(&root, &synth).unwrap_err();
    assert!(err.contains("binding"), "{err}");
}

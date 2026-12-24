// SPDX-License-Identifier: MIT
//! Synthetic integration tests for `device_tools::hardware` (sysfs telemetry and
//! read-only V4L2 video capability probing). Zero real hardware or `/dev/video*`
//! nodes are opened by these tests.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use device_tools::common::TextRender;
use device_tools::hardware::sysfs::{
    PMIC_THERMAL_ZONES, REQUIRED_TSENS_ZONES, STEP_THROTTLE_ZONES, TSENS_OVERHEAT_MC,
    inspect_root_fd, open_hardware_inspect_root,
};
use device_tools::hardware::video::{
    FOURCC_Y10P, MAX_ENUM_FORMATS, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
    V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, V4L2_CAP_DEVICE_CAPS, V4L2_CAP_IO_MC, V4L2_CAP_STREAMING,
    V4L2_CAP_VIDEO_CAPTURE, V4L2_CAP_VIDEO_CAPTURE_MPLANE, V4L2_CAP_VIDEO_M2M_MPLANE,
    V4L2_FMT_FLAG_COMPRESSED, V4L2_FMT_FLAG_DYN_RESOLUTION, V4L2_FRMSIZE_TYPE_CONTINUOUS,
    V4L2_FRMSIZE_TYPE_DISCRETE, V4L2_FRMSIZE_TYPE_STEPWISE, V4l2Capability, V4l2Errno, V4l2FmtDesc,
    V4l2FrmSizeEnum, V4l2Transport, VIDEO_MAJOR, VideoDeviceNodeInfo, inspect_video_transport,
    parse_video_device_path, v4l2_fourcc, validate_video_node_fd,
};
use device_tools::hardware::{
    BatteryChargeStatus, BatteryHealth, BoardIdentityStatus, DeviceTreeSource,
    HardwareInspectStatus, InspectArgs, V4l2BufferType, VideoArgs, VideoDriverClass,
    VideoDriverRole, VideoFrameSizeSummary, VideoInspectStatus, inspect, video,
};
use tempfile::TempDir as RawTempDir;

struct TempDir {
    _inner: RawTempDir,
    path: PathBuf,
}

impl TempDir {
    fn new() -> std::io::Result<Self> {
        let inner = RawTempDir::new()?;
        let path = inner.path().canonicalize()?;
        Ok(Self {
            _inner: inner,
            path,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, data).expect("write fixture file");
}

fn populate_complete_pico4_root(root: &Path) {
    // Devicetree base + real Linux-style absolute in-root symlink /proc/device-tree -> /sys/firmware/devicetree/base.
    write_file(
        &root.join("sys/firmware/devicetree/base/compatible"),
        b"pico,phoenix\0qcom,sm8250\0",
    );
    fs::create_dir_all(root.join("proc")).expect("create proc dir");
    symlink(
        "/sys/firmware/devicetree/base",
        root.join("proc/device-tree"),
    )
    .expect("create proc/device-tree symlink");

    // Thermal zones: 14 required CPU/GPU TSENS + 3 PMIC + 7 step-throttle zones via real class symlinks.
    fs::create_dir_all(root.join("sys/class/thermal")).expect("create thermal class");
    let mut zone_idx: usize = 0;
    for (offset, &zone_name) in REQUIRED_TSENS_ZONES.iter().enumerate() {
        let dev_dir = root.join(format!(
            "sys/devices/virtual/thermal/thermal_zone{zone_idx}"
        ));
        write_file(&dev_dir.join("type"), format!("{zone_name}\n").as_bytes());
        let temp_mc = 42_000 + (offset as i64) * 500;
        write_file(&dev_dir.join("temp"), format!("{temp_mc}\n").as_bytes());
        symlink(
            format!("../../devices/virtual/thermal/thermal_zone{zone_idx}"),
            root.join(format!("sys/class/thermal/thermal_zone{zone_idx}")),
        )
        .expect("create thermal class symlink");
        zone_idx += 1;
    }
    for &zone_name in &PMIC_THERMAL_ZONES {
        let dev_dir = root.join(format!(
            "sys/devices/virtual/thermal/thermal_zone{zone_idx}"
        ));
        write_file(&dev_dir.join("type"), format!("{zone_name}\n").as_bytes());
        write_file(&dev_dir.join("temp"), b"36500\n");
        symlink(
            format!("../../devices/virtual/thermal/thermal_zone{zone_idx}"),
            root.join(format!("sys/class/thermal/thermal_zone{zone_idx}")),
        )
        .expect("create pmic thermal class symlink");
        zone_idx += 1;
    }
    for &zone_name in &STEP_THROTTLE_ZONES {
        let dev_dir = root.join(format!(
            "sys/devices/virtual/thermal/thermal_zone{zone_idx}"
        ));
        write_file(&dev_dir.join("type"), format!("{zone_name}\n").as_bytes());
        write_file(&dev_dir.join("temp"), b"41000\n");
        symlink(
            format!("../../devices/virtual/thermal/thermal_zone{zone_idx}"),
            root.join(format!("sys/class/thermal/thermal_zone{zone_idx}")),
        )
        .expect("create step thermal class symlink");
        zone_idx += 1;
    }

    // PM8150B battery via class symlink.
    let batt_dev = root.join("sys/devices/platform/soc/pm8150b/power_supply/battery");
    write_file(&batt_dev.join("capacity"), b"78\n");
    write_file(&batt_dev.join("status"), b"Discharging\n");
    write_file(&batt_dev.join("temp"), b"315\n");
    write_file(&batt_dev.join("health"), b"Good\n");
    write_file(&batt_dev.join("voltage_now"), b"4120000\n");
    write_file(&batt_dev.join("current_now"), b"-850000\n");
    fs::create_dir_all(root.join("sys/class/power_supply")).expect("create power_supply class");
    symlink(
        "../../devices/platform/soc/pm8150b/power_supply/battery",
        root.join("sys/class/power_supply/battery"),
    )
    .expect("create battery symlink");

    // Panel backlight via class symlink.
    let bl_dev = root.join("sys/devices/platform/soc/panel/backlight/pico4-panel");
    write_file(&bl_dev.join("bl_power"), b"0\n");
    write_file(&bl_dev.join("brightness"), b"128\n");
    write_file(&bl_dev.join("max_brightness"), b"255\n");
    fs::create_dir_all(root.join("sys/class/backlight")).expect("create backlight class");
    symlink(
        "../../devices/platform/soc/panel/backlight/pico4-panel",
        root.join("sys/class/backlight/pico4-panel"),
    )
    .expect("create backlight symlink");

    // DRM/DSI display connector via class symlink.
    let drm_dev = root.join("sys/devices/platform/soc/drm/card0/card0-DSI-1");
    write_file(&drm_dev.join("status"), b"connected\n");
    write_file(&drm_dev.join("modes"), b"4320x2160\n");
    fs::create_dir_all(root.join("sys/class/drm")).expect("create drm class");
    symlink(
        "../../devices/platform/soc/drm/card0/card0-DSI-1",
        root.join("sys/class/drm/card0-DSI-1"),
    )
    .expect("create drm symlink");
}

fn copy_c_bytes<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut buf = [0_u8; N];
    let len = text.len().min(N.saturating_sub(1));
    buf[..len].copy_from_slice(&text[..len]);
    buf
}

struct MockV4l2Transport {
    cap: Result<V4l2Capability, V4l2Errno>,
    formats: BTreeMap<u32, Vec<V4l2FmtDesc>>,
    framesizes: BTreeMap<u32, Vec<V4l2FrmSizeEnum>>,
    enum_fmt_errors: BTreeMap<u32, V4l2Errno>,
    framesize_errors: BTreeMap<u32, V4l2Errno>,
}

impl V4l2Transport for MockV4l2Transport {
    fn querycap(&self) -> Result<V4l2Capability, V4l2Errno> {
        self.cap
    }

    fn enum_fmt(&self, index: u32, buf_type: u32) -> Result<Option<V4l2FmtDesc>, V4l2Errno> {
        if let Some(&err) = self.enum_fmt_errors.get(&buf_type) {
            return Err(err);
        }
        let Some(list) = self.formats.get(&buf_type) else {
            return Ok(None);
        };
        Ok(list.get(index as usize).copied())
    }

    fn enum_framesizes(
        &self,
        index: u32,
        pixel_format: u32,
    ) -> Result<Option<V4l2FrmSizeEnum>, V4l2Errno> {
        if let Some(&err) = self.framesize_errors.get(&pixel_format) {
            return Err(err);
        }
        let Some(list) = self.framesizes.get(&pixel_format) else {
            return Ok(None);
        };
        Ok(list.get(index as usize).copied())
    }
}

#[test]
fn inspect_root_opener_permits_only_literal_slash_without_reading_hardware() {
    // Special case opens exact literal "/" read-only; drop immediately without reading host proc/sys.
    let (fs_root_fd, is_fs_root) =
        open_hardware_inspect_root(Path::new("/")).expect("literal / should open read-only");
    assert!(is_fs_root);
    drop(fs_root_fd);

    // Non-literal variants that normalize to "/" must NOT enter the special case.
    for non_literal in ["//", "/.", "/..", "/./"] {
        assert!(
            open_hardware_inspect_root(Path::new(non_literal)).is_err(),
            "non-literal root variant must be rejected"
        );
    }

    // Regular offline synthetic fixture opens via common::open_confined_dir with flag false.
    let tmp = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp.path());
    let (fixture_fd, fixture_is_fs_root) =
        open_hardware_inspect_root(tmp.path()).expect("offline fixture root should open");
    assert!(!fixture_is_fs_root);

    // Exercise inspect_root_fd with root_is_filesystem_root=true against the private synthetic fixture
    // without touching real host /proc or /sys.
    let report =
        inspect_root_fd(fixture_fd.as_fd(), true).expect("synthetic root_fd inspect should pass");
    assert_eq!(report.status, HardwareInspectStatus::CompatibleSnapshot);
    assert_eq!(report.exit_code(), 0);
    assert!(report.root_is_filesystem_root);
    assert!(
        report
            .render_text()
            .contains("root_is_filesystem_root=true")
    );
}

#[test]
fn inspect_positive_complete_pico4_fixture_with_class_symlinks() {
    let tmp = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp.path());

    let report = inspect(&InspectArgs {
        root: tmp.path().to_path_buf(),
    })
    .expect("inspect should succeed");

    assert_eq!(report.status, HardwareInspectStatus::CompatibleSnapshot);
    assert_eq!(report.exit_code(), 0);
    assert!(report.board_compatible);
    assert!(report.all_required_sensors_present);
    assert!(report.read_only_inspection);
    assert!(!report.root_is_filesystem_root);
    assert!(!report.safety_interlock_proven);
    assert!(!report.physical_hardware_verified);
    assert!(!report.installation_allowed);
    assert!(report.blockers.is_empty());

    assert_eq!(
        report.board_identity.status,
        BoardIdentityStatus::Pico4Phoenix
    );
    assert_eq!(
        report.board_identity.source,
        Some(DeviceTreeSource::ProcDeviceTree)
    );
    assert!(report.board_identity.has_pico_phoenix);
    assert!(report.board_identity.has_qcom_sm8250);
    assert_eq!(report.board_identity.compatible_token_count, 2);

    assert_eq!(report.thermal.readable_required_zone_count, 14);
    assert_eq!(report.thermal.pmic_zones.len(), 3);
    assert_eq!(report.thermal.step_throttle_zone_count, 7);
    assert_eq!(report.thermal.min_cpu_gpu_temp_mc, Some(42_000));
    assert_eq!(report.thermal.max_cpu_gpu_temp_mc, Some(48_500));
    assert_eq!(
        report.thermal.hottest_required_zone,
        Some("gpu-bottom-thermal")
    );

    assert!(report.battery.supply_present);
    assert_eq!(report.battery.capacity_pct, Some(78));
    assert_eq!(
        report.battery.status,
        Some(BatteryChargeStatus::Discharging)
    );
    assert_eq!(report.battery.temp_decideg_c, Some(315));
    assert_eq!(report.battery.health, Some(BatteryHealth::Good));
    assert_eq!(report.battery.voltage_uv, Some(4_120_000));
    assert_eq!(report.battery.current_ua, Some(-850_000));

    assert!(report.backlight.present);
    assert_eq!(report.backlight.bl_power, Some(0));
    assert_eq!(report.backlight.panel_on, Some(true));
    assert_eq!(report.backlight.brightness, Some(128));
    assert_eq!(report.backlight.max_brightness, Some(255));

    assert!(report.display.drm_class_present);
    assert_eq!(report.display.dsi_connector_count, 1);
    assert_eq!(report.display.connected_dsi_count, 1);
    assert!(report.display.has_4320x2160_mode);
    assert!(report.display.mode_check_read_only);

    let rendered = report.render_text();
    assert!(rendered.contains("compatible_snapshot"));
    assert!(rendered.contains("installation_allowed=false"));
    assert!(rendered.contains("safety_interlock_proven=false"));
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(json.contains("\"compatible_snapshot\""));
}

#[test]
fn inspect_rejects_symlink_root_and_missing_root() {
    let tmp = TempDir::new().expect("create tempdir");
    let real_root = tmp.path().join("real_root");
    populate_complete_pico4_root(&real_root);
    let link_root = tmp.path().join("SECRET_SYMLINK_ROOT_12345");
    symlink(&real_root, &link_root).expect("create symlink root");

    let err =
        inspect(&InspectArgs { root: link_root }).expect_err("symlink --root must be rejected");
    assert!(!err.to_string().contains("SECRET_SYMLINK_ROOT_12345"));

    let missing_root = tmp.path().join("SECRET_MISSING_ROOT_67890");
    let err_missing =
        inspect(&InspectArgs { root: missing_root }).expect_err("missing --root must be rejected");
    assert!(
        !err_missing
            .to_string()
            .contains("SECRET_MISSING_ROOT_67890")
    );
}

#[test]
fn inspect_blocks_escaping_symlinks_and_loops_inside_root() {
    let outside = TempDir::new().expect("create outside tempdir");
    let outside_temp = outside.path().join("outside_temp");
    write_file(&outside_temp, b"44000\n");
    let outside_dt = outside.path().join("outside_compatible");
    write_file(&outside_dt, b"pico,phoenix\0qcom,sm8250\0");

    // 1. Absolute symlink escaping root on a required thermal sensor.
    let tmp = TempDir::new().expect("create fixture tempdir");
    populate_complete_pico4_root(tmp.path());
    let z0_temp = tmp
        .path()
        .join("sys/devices/virtual/thermal/thermal_zone0/temp");
    fs::remove_file(&z0_temp).expect("remove z0 temp");
    symlink(&outside_temp, &z0_temp).expect("create escaping absolute symlink");

    let report = inspect(&InspectArgs {
        root: tmp.path().to_path_buf(),
    })
    .expect("inspect returns blocked report");
    assert_eq!(report.status, HardwareInspectStatus::Blocked);
    assert_eq!(report.exit_code(), 2);
    assert!(
        report
            .thermal
            .invalid_required_zones
            .contains(&"cpu0-thermal")
    );

    // 2. Relative escaping symlink (`../../../../../../...`) on thermal_zone1/temp.
    let tmp_rel = TempDir::new().expect("create relative escape tempdir");
    populate_complete_pico4_root(tmp_rel.path());
    let z1_temp = tmp_rel
        .path()
        .join("sys/devices/virtual/thermal/thermal_zone1/temp");
    fs::remove_file(&z1_temp).expect("remove z1 temp");
    let rel_escape = format!(
        "../../../../../../../../../../../..{}",
        outside_temp.to_str().expect("utf8 outside path")
    );
    symlink(rel_escape, &z1_temp).expect("create escaping relative symlink");

    let report_rel = inspect(&InspectArgs {
        root: tmp_rel.path().to_path_buf(),
    })
    .expect("inspect returns blocked report");
    assert_eq!(report_rel.status, HardwareInspectStatus::Blocked);
    assert_eq!(report_rel.exit_code(), 2);
    assert!(
        report_rel
            .thermal
            .invalid_required_zones
            .contains(&"cpu1-thermal")
    );

    // 3. Escaping symlink on proc/device-tree/compatible must not fall back to sys/firmware/devicetree.
    let tmp_dt = TempDir::new().expect("create dt escape tempdir");
    populate_complete_pico4_root(tmp_dt.path());
    fs::remove_file(tmp_dt.path().join("proc/device-tree")).expect("remove proc/device-tree link");
    fs::create_dir_all(tmp_dt.path().join("proc/device-tree"))
        .expect("create proc/device-tree dir");
    symlink(
        &outside_dt,
        tmp_dt.path().join("proc/device-tree/compatible"),
    )
    .expect("create escaping dt symlink");

    let report_dt = inspect(&InspectArgs {
        root: tmp_dt.path().to_path_buf(),
    })
    .expect("inspect returns blocked report");
    assert_eq!(report_dt.status, HardwareInspectStatus::Blocked);
    assert_eq!(report_dt.exit_code(), 2);
    assert!(!report_dt.board_compatible);
    assert_eq!(
        report_dt.board_identity.status,
        BoardIdentityStatus::Missing
    );

    // 4. Symlink loop inside battery/capacity fails closed.
    let tmp_loop = TempDir::new().expect("create loop tempdir");
    populate_complete_pico4_root(tmp_loop.path());
    let cap_path = tmp_loop
        .path()
        .join("sys/devices/platform/soc/pm8150b/power_supply/battery/capacity");
    let loop_b = tmp_loop
        .path()
        .join("sys/devices/platform/soc/pm8150b/power_supply/battery/loop_b");
    fs::remove_file(&cap_path).expect("remove capacity");
    symlink("loop_b", &cap_path).expect("create loop a");
    symlink("capacity", &loop_b).expect("create loop b");

    let report_loop = inspect(&InspectArgs {
        root: tmp_loop.path().to_path_buf(),
    })
    .expect("inspect returns blocked report");
    assert_eq!(report_loop.status, HardwareInspectStatus::Blocked);
    assert_eq!(report_loop.exit_code(), 2);
    assert_eq!(report_loop.battery.capacity_pct, None);
}

#[test]
fn inspect_blocks_forbidden_unsupported_and_missing_board_identities() {
    let cases: [(&[u8], BoardIdentityStatus); 3] = [
        (
            b"valve,deckard\0qcom,sm8650\0",
            BoardIdentityStatus::ForbiddenVirtualOrForeignTarget,
        ),
        (
            b"linux,dummy-virt\0qemu,virt\0",
            BoardIdentityStatus::ForbiddenVirtualOrForeignTarget,
        ),
        (b"qcom,sm8250\0", BoardIdentityStatus::UnsupportedDevice),
    ];

    for (compat_bytes, expected_status) in cases {
        let tmp = TempDir::new().expect("create tempdir");
        populate_complete_pico4_root(tmp.path());
        write_file(
            &tmp.path().join("sys/firmware/devicetree/base/compatible"),
            compat_bytes,
        );
        let report = inspect(&InspectArgs {
            root: tmp.path().to_path_buf(),
        })
        .expect("inspect returns blocked report");
        assert_eq!(report.board_identity.status, expected_status);
        assert!(!report.board_compatible);
        assert_eq!(report.status, HardwareInspectStatus::Blocked);
        assert_eq!(report.exit_code(), 2);
    }

    // Missing DT completely.
    let tmp_missing = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_missing.path());
    fs::remove_file(tmp_missing.path().join("proc/device-tree")).expect("remove proc link");
    fs::remove_file(
        tmp_missing
            .path()
            .join("sys/firmware/devicetree/base/compatible"),
    )
    .expect("remove sys compatible");
    let report_missing = inspect(&InspectArgs {
        root: tmp_missing.path().to_path_buf(),
    })
    .expect("inspect returns blocked report");
    assert_eq!(
        report_missing.board_identity.status,
        BoardIdentityStatus::Missing
    );
    assert_eq!(report_missing.exit_code(), 2);
}

#[test]
fn inspect_blocks_missing_overheat_invalid_and_duplicate_tsens_zones() {
    // Missing one required zone.
    let tmp_missing = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_missing.path());
    fs::remove_file(tmp_missing.path().join("sys/class/thermal/thermal_zone0"))
        .expect("remove thermal_zone0");
    let rep_missing = inspect(&InspectArgs {
        root: tmp_missing.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_missing.exit_code(), 2);
    assert_eq!(rep_missing.thermal.readable_required_zone_count, 13);
    assert!(
        rep_missing
            .thermal
            .missing_required_zones
            .contains(&"cpu0-thermal")
    );

    // Overheating zone at 95.1 C.
    let tmp_hot = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_hot.path());
    write_file(
        &tmp_hot
            .path()
            .join("sys/devices/virtual/thermal/thermal_zone12/temp"),
        format!("{TSENS_OVERHEAT_MC}\n").as_bytes(),
    );
    let rep_hot = inspect(&InspectArgs {
        root: tmp_hot.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_hot.exit_code(), 2);
    assert!(
        rep_hot
            .thermal
            .overheating_required_zones
            .contains(&"gpu-top-thermal")
    );

    // Out-of-range zero reading.
    let tmp_zero = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_zero.path());
    write_file(
        &tmp_zero
            .path()
            .join("sys/devices/virtual/thermal/thermal_zone2/temp"),
        b"0\n",
    );
    let rep_zero = inspect(&InspectArgs {
        root: tmp_zero.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_zero.exit_code(), 2);
    assert!(
        rep_zero
            .thermal
            .invalid_required_zones
            .contains(&"cpu2-thermal")
    );

    // Duplicate required zone (cannot spoof 14 distinct zones or hide conflict).
    let tmp_dup = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_dup.path());
    let dup_dev = tmp_dup
        .path()
        .join("sys/devices/virtual/thermal/thermal_zone99");
    write_file(&dup_dev.join("type"), b"cpu0-thermal\n");
    write_file(&dup_dev.join("temp"), b"43000\n");
    symlink(
        "../../devices/virtual/thermal/thermal_zone99",
        tmp_dup.path().join("sys/class/thermal/thermal_zone99"),
    )
    .expect("create dup symlink");
    let rep_dup = inspect(&InspectArgs {
        root: tmp_dup.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_dup.exit_code(), 2);
    assert!(
        rep_dup
            .thermal
            .invalid_required_zones
            .contains(&"cpu0-thermal")
    );
}

#[test]
fn inspect_blocks_battery_faults_and_warns_on_notice_or_missing_backlight() {
    // Empty battery (<= 1%) -> blocked.
    let tmp_empty = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_empty.path());
    write_file(
        &tmp_empty
            .path()
            .join("sys/devices/platform/soc/pm8150b/power_supply/battery/capacity"),
        b"1\n",
    );
    let rep_empty = inspect(&InspectArgs {
        root: tmp_empty.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_empty.exit_code(), 2);
    assert!(rep_empty.battery.is_empty);

    // Overheat battery (> 59.0 C) -> blocked.
    let tmp_hot = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_hot.path());
    write_file(
        &tmp_hot
            .path()
            .join("sys/devices/platform/soc/pm8150b/power_supply/battery/temp"),
        b"591\n",
    );
    let rep_hot = inspect(&InspectArgs {
        root: tmp_hot.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_hot.exit_code(), 2);
    assert!(rep_hot.battery.is_overheat);

    // Hot notice (58.5 C) + missing backlight -> compatible snapshot with explicit warnings.
    let tmp_warn = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_warn.path());
    write_file(
        &tmp_warn
            .path()
            .join("sys/devices/platform/soc/pm8150b/power_supply/battery/temp"),
        b"585\n",
    );
    fs::remove_file(tmp_warn.path().join("sys/class/backlight/pico4-panel"))
        .expect("remove backlight link");
    let rep_warn = inspect(&InspectArgs {
        root: tmp_warn.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_warn.exit_code(), 0);
    assert!(rep_warn.battery.is_hot_notice);
    assert!(!rep_warn.backlight.present);
    assert!(
        rep_warn
            .warnings
            .iter()
            .any(|w| w.code == "battery_hot_notice")
    );
    assert!(
        rep_warn
            .warnings
            .iter()
            .any(|w| w.code == "backlight_node_missing")
    );
}

#[test]
fn inspect_blocks_disconnected_wrong_mode_dsi_and_oversized_sysfs() {
    // Disconnected DSI connector -> blocked.
    let tmp_disc = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_disc.path());
    write_file(
        &tmp_disc
            .path()
            .join("sys/devices/platform/soc/drm/card0/card0-DSI-1/status"),
        b"disconnected\n",
    );
    let rep_disc = inspect(&InspectArgs {
        root: tmp_disc.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_disc.exit_code(), 2);
    assert_eq!(rep_disc.display.connected_dsi_count, 0);
    assert_eq!(rep_disc.display.disconnected_dsi_count, 1);

    // Connected DSI with wrong mode -> blocked.
    let tmp_mode = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_mode.path());
    write_file(
        &tmp_mode
            .path()
            .join("sys/devices/platform/soc/drm/card0/card0-DSI-1/modes"),
        b"1920x1080\n",
    );
    let rep_mode = inspect(&InspectArgs {
        root: tmp_mode.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_mode.exit_code(), 2);
    assert!(!rep_mode.display.has_4320x2160_mode);

    // Oversized sysfs attribute (> 256 bytes) fails closed as invalid reading.
    let tmp_big = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_big.path());
    let oversized = vec![b'5'; 512];
    write_file(
        &tmp_big
            .path()
            .join("sys/devices/virtual/thermal/thermal_zone0/temp"),
        &oversized,
    );
    let rep_big = inspect(&InspectArgs {
        root: tmp_big.path().to_path_buf(),
    })
    .expect("inspect");
    assert_eq!(rep_big.exit_code(), 2);
    assert!(
        rep_big
            .thermal
            .invalid_required_zones
            .contains(&"cpu0-thermal")
    );
}

#[test]
fn inspect_redacts_paths_raw_dt_and_unknown_sensors() {
    let base = TempDir::new().expect("create base tempdir");
    let root = base.path().join("PRIVACY_SENTINEL_ROOT_98765");
    populate_complete_pico4_root(&root);
    write_file(
        &root.join("sys/firmware/devicetree/base/compatible"),
        b"vendor,PRIVACY_SENTINEL_DT_54321\0",
    );
    let extra_zone = root.join("sys/devices/virtual/thermal/thermal_zone98");
    write_file(&extra_zone.join("type"), b"PRIVACY_SENTINEL_ZONE_11111\n");
    write_file(&extra_zone.join("temp"), b"35000\n");
    symlink(
        "../../devices/virtual/thermal/thermal_zone98",
        root.join("sys/class/thermal/thermal_zone98"),
    )
    .expect("create extra zone symlink");
    write_file(
        &root.join("sys/devices/platform/soc/pm8150b/power_supply/battery/status"),
        b"PRIVACY_SENTINEL_BATT_22222\n",
    );
    write_file(
        &root.join("sys/devices/platform/soc/pm8150b/power_supply/battery/health"),
        b"PRIVACY_SENTINEL_HEALTH_33333\n",
    );

    let report = inspect(&InspectArgs { root }).expect("inspect");
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.thermal.unknown_zone_count, 1);
    assert_eq!(report.battery.health, Some(BatteryHealth::OtherRedacted));

    let json = serde_json::to_string(&report).expect("serialize");
    let text = report.render_text();
    for sentinel in [
        "PRIVACY_SENTINEL_ROOT_98765",
        "PRIVACY_SENTINEL_DT_54321",
        "PRIVACY_SENTINEL_ZONE_11111",
        "PRIVACY_SENTINEL_BATT_22222",
        "PRIVACY_SENTINEL_HEALTH_33333",
    ] {
        assert!(!json.contains(sentinel), "JSON leaked sentinel");
        assert!(!text.contains(sentinel), "text leaked sentinel");
    }
}

#[test]
fn video_uapi_abi_layout_and_opcodes_match_linux_x86_64_and_aarch64() {
    assert_eq!(VIDEO_MAJOR, 81);
    assert_eq!(std::mem::size_of::<V4l2Capability>(), 104);
    assert_eq!(std::mem::align_of::<V4l2Capability>(), 4);
    assert_eq!(std::mem::size_of::<V4l2FmtDesc>(), 64);
    assert_eq!(std::mem::align_of::<V4l2FmtDesc>(), 4);
    assert_eq!(std::mem::size_of::<V4l2FrmSizeEnum>(), 44);
    assert_eq!(std::mem::align_of::<V4l2FrmSizeEnum>(), 4);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(target_env = "musl")
    ))]
    {
        use device_tools::hardware::video::{VIDIOC_ENUM_FMT, VIDIOC_ENUM_FRAMESIZES, VIDIOC_QUERYCAP};

        assert_eq!(VIDIOC_QUERYCAP, 0x8068_5600);
        assert_eq!(VIDIOC_ENUM_FMT, 0xC040_5602);
        assert_eq!(VIDIOC_ENUM_FRAMESIZES, 0xC02C_564A);
    }
    assert_eq!(
        v4l2_fourcc(b'N', b'V', b'1', b'2'),
        u32::from_le_bytes(*b"NV12")
    );
    assert_eq!(FOURCC_Y10P, u32::from_le_bytes(*b"Y10P"));
}

#[test]
fn video_path_validation_and_char_device_gate_without_touching_hardware() {
    assert_eq!(
        parse_video_device_path(Path::new("/dev/video0")).expect("video0"),
        0
    );
    assert_eq!(
        parse_video_device_path(Path::new("/dev/video32")).expect("video32"),
        32
    );
    assert_eq!(
        parse_video_device_path(Path::new("/dev/video255")).expect("video255"),
        255
    );

    for bad in [
        "",
        "video0",
        "/dev/video",
        "/dev/null",
        "/dev/video00",
        "/dev/video01",
        "/dev/video256",
        "/dev/video-1",
        "/dev/video0/",
        "/dev/video0/../null",
        "//dev/video0",
        "/tmp/PRIVACY_DEV_PATH_44444/video0",
    ] {
        let err = parse_video_device_path(Path::new(bad)).expect_err("must reject invalid path");
        assert_eq!(err.code(), "invalid_video_device_path");
        assert!(!err.to_string().contains("PRIVACY_DEV_PATH_44444"));
    }

    // Top-level `video()` rejects non-`/dev/videoN` paths before any filesystem call.
    let err_cli = video(&VideoArgs {
        device: PathBuf::from("/tmp/PRIVACY_DEV_PATH_44444/video0"),
    })
    .expect_err("must reject non-/dev/videoN");
    assert_eq!(err_cli.code(), "invalid_video_device_path");
    assert!(!err_cli.to_string().contains("PRIVACY_DEV_PATH_44444"));

    // Live fstat check rejects a regular file FD before any ioctl can be issued.
    let tmp = TempDir::new().expect("create tempdir");
    let regular_path = tmp.path().join("fake_video0");
    write_file(&regular_path, b"not a char device");
    let fh = fs::File::open(&regular_path).expect("open regular file");
    let stat_err = validate_video_node_fd(fh.as_fd(), 0)
        .expect_err("regular file must fail character device check");
    assert_eq!(stat_err.code(), "video_device_not_char_node");

    // Wrong character device major (e.g. major 1 != 81) rejected before querycap.
    let mock = MockV4l2Transport {
        cap: Ok(V4l2Capability::zeroed()),
        formats: BTreeMap::new(),
        framesizes: BTreeMap::new(),
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let major_err = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 0,
            major: 1,
            minor: 3,
        },
        &mock,
    )
    .expect_err("wrong major must fail closed");
    assert_eq!(major_err.code(), "video_device_wrong_major");
}

#[test]
fn video_mock_transport_qcom_venus_m2m_codec() {
    let mut cap = V4l2Capability::zeroed();
    cap.driver = copy_c_bytes(b"qcom-venus");
    cap.card = copy_c_bytes(b"Qualcomm Venus video decoder");
    cap.bus_info = copy_c_bytes(b"plat:aa00000.video-codec:dec");
    cap.version = (7 << 16) | (2 << 8);
    cap.capabilities = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS;
    cap.device_caps = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING;

    let mut fmt_out = V4l2FmtDesc::zeroed();
    fmt_out.index = 0;
    fmt_out.buf_type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    fmt_out.flags = V4L2_FMT_FLAG_COMPRESSED | V4L2_FMT_FLAG_DYN_RESOLUTION;
    fmt_out.description = copy_c_bytes(b"H.264");
    fmt_out.pixelformat = v4l2_fourcc(b'H', b'2', b'6', b'4');

    let mut fmt_cap = V4l2FmtDesc::zeroed();
    fmt_cap.index = 0;
    fmt_cap.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_cap.description = copy_c_bytes(b"Y/UV 4:2:0");
    fmt_cap.pixelformat = v4l2_fourcc(b'N', b'V', b'1', b'2');

    let mut frm_step = V4l2FrmSizeEnum::zeroed();
    frm_step.index = 0;
    frm_step.pixel_format = fmt_out.pixelformat;
    frm_step.frmsize_type = V4L2_FRMSIZE_TYPE_STEPWISE;
    frm_step.size_data = [64, 4096, 16, 64, 2160, 16];

    let mut formats = BTreeMap::new();
    formats.insert(V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, vec![fmt_out]);
    formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_cap]);
    let mut framesizes = BTreeMap::new();
    framesizes.insert(fmt_out.pixelformat, vec![frm_step]);

    let transport = MockV4l2Transport {
        cap: Ok(cap),
        formats,
        framesizes,
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 32,
            major: VIDEO_MAJOR,
            minor: 32,
        },
        &transport,
    )
    .expect("venus query should succeed");

    assert_eq!(
        report.status,
        VideoInspectStatus::RecognizedDriverCapabilities
    );
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.driver_class, VideoDriverClass::QcomVenus);
    assert_eq!(report.driver_role, VideoDriverRole::QualcommVenusCodec);
    assert_eq!(report.kernel_version, [7, 2, 0]);
    assert!(report.query_complete);
    assert!(report.venus_m2m_capabilities_present);
    assert!(!report.tracking_format_and_dimensions_compatible);
    assert!(!report.headset_identity_proven);
    assert!(!report.sensor_identity_proven);
    assert!(report.read_only_query_only);
    assert!(!report.hardware_mutated);
    assert!(!report.streaming_started);
    assert!(!report.installation_allowed);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "driver_name_not_headset_identity")
    );
    assert_eq!(report.formats.len(), 2);
    assert!(report.formats.iter().any(|f| {
        f.buf_type == V4l2BufferType::VideoOutputMplane
            && f.pixelformat_fourcc == "H264"
            && f.compressed
            && matches!(
                f.frame_sizes.first(),
                Some(VideoFrameSizeSummary::Stepwise {
                    max_width: 4096,
                    max_height: 2160,
                    ..
                })
            )
    }));
}

#[test]
fn video_mock_transport_qcom_camss_tracking_envelope_not_sensor_proof() {
    // Matches pinned camss-video.c: driver="qcom-camss", V4L2_CAP_IO_MC,
    // and V4L2_FRMSIZE_TYPE_CONTINUOUS 1..=8191 x 1..=8191.
    let mut cap = V4l2Capability::zeroed();
    cap.driver = copy_c_bytes(b"qcom-camss");
    cap.card = copy_c_bytes(b"Qualcomm Camera Subsystem");
    cap.bus_info = copy_c_bytes(b"platform:acb3000.camss");
    cap.version = (7 << 16) | (2 << 8);
    cap.capabilities =
        V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC | V4L2_CAP_DEVICE_CAPS;
    cap.device_caps = V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC;

    let mut fmt_y10p = V4l2FmtDesc::zeroed();
    fmt_y10p.index = 0;
    fmt_y10p.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_y10p.description = copy_c_bytes(b"10-bit Greyscale (MIPI Packed)");
    fmt_y10p.pixelformat = FOURCC_Y10P;

    let mut frm_cont = V4l2FrmSizeEnum::zeroed();
    frm_cont.index = 0;
    frm_cont.pixel_format = FOURCC_Y10P;
    frm_cont.frmsize_type = V4L2_FRMSIZE_TYPE_CONTINUOUS;
    frm_cont.size_data = [1, 8191, 1, 1, 8191, 1];

    let mut formats = BTreeMap::new();
    formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_y10p]);
    let mut framesizes = BTreeMap::new();
    framesizes.insert(FOURCC_Y10P, vec![frm_cont]);

    let transport = MockV4l2Transport {
        cap: Ok(cap),
        formats,
        framesizes,
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 0,
            major: VIDEO_MAJOR,
            minor: 0,
        },
        &transport,
    )
    .expect("camss query should succeed");

    assert_eq!(
        report.status,
        VideoInspectStatus::RecognizedDriverCapabilities
    );
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.driver_class, VideoDriverClass::QcomCamss);
    assert_eq!(report.driver_role, VideoDriverRole::QualcommCamssCapture);
    assert!(report.query_complete);
    assert!(report.tracking_format_and_dimensions_compatible);
    assert!(!report.venus_m2m_capabilities_present);
    assert!(!report.headset_identity_proven);
    assert!(!report.sensor_identity_proven);
    assert!(report.capability_flags.io_mc);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "camss_sensor_identity_unverified")
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "driver_name_not_headset_identity")
    );
    assert_eq!(report.formats.len(), 1);
    assert_eq!(report.formats[0].pixelformat_fourcc, "Y10P");
    let rendered = report.render_text();
    assert!(rendered.contains("recognized_driver_capabilities"));
    assert!(rendered.contains("headset_identity_proven=false"));
    assert!(rendered.contains("sensor_identity_proven=false"));
}

#[test]
fn video_mock_transport_inconclusive_controls_never_pass() {
    // 1. Arbitrary qcom-camss PIX/YUV streaming node without monochrome tracking format -> exit 2.
    let mut camss_cap = V4l2Capability::zeroed();
    camss_cap.driver = copy_c_bytes(b"qcom-camss");
    camss_cap.version = (7 << 16) | (2 << 8);
    camss_cap.capabilities =
        V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC | V4L2_CAP_DEVICE_CAPS;
    camss_cap.device_caps = V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC;

    let mut fmt_nv12 = V4l2FmtDesc::zeroed();
    fmt_nv12.index = 0;
    fmt_nv12.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_nv12.pixelformat = v4l2_fourcc(b'N', b'V', b'1', b'2');

    let mut frm_pix = V4l2FrmSizeEnum::zeroed();
    frm_pix.index = 0;
    frm_pix.pixel_format = fmt_nv12.pixelformat;
    frm_pix.frmsize_type = V4L2_FRMSIZE_TYPE_CONTINUOUS;
    frm_pix.size_data = [1, 8191, 1, 1, 4096, 1];

    let mut nv12_formats = BTreeMap::new();
    nv12_formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_nv12]);
    let mut nv12_framesizes = BTreeMap::new();
    nv12_framesizes.insert(fmt_nv12.pixelformat, vec![frm_pix]);

    let nv12_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 4,
            major: VIDEO_MAJOR,
            minor: 4,
        },
        &MockV4l2Transport {
            cap: Ok(camss_cap),
            formats: nv12_formats,
            framesizes: nv12_framesizes,
            enum_fmt_errors: BTreeMap::new(),
            framesize_errors: BTreeMap::new(),
        },
    )
    .expect("arbitrary camss node returns inconclusive report");
    assert_eq!(
        nv12_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(nv12_report.exit_code(), 2);
    assert!(!nv12_report.tracking_format_and_dimensions_compatible);
    assert!(!nv12_report.headset_identity_proven);
    assert!(
        nv12_report
            .warnings
            .iter()
            .any(|w| w.code == "camss_tracking_mode_unconfirmed")
    );
    assert!(
        nv12_report
            .blockers
            .iter()
            .any(|b| b.code == "camss_tracking_envelope_unconfirmed")
    );

    // 2. qcom-camss Y10P node with incompatible discrete dimensions (1920x1080 only) -> exit 2.
    let mut fmt_y10p = V4l2FmtDesc::zeroed();
    fmt_y10p.index = 0;
    fmt_y10p.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_y10p.pixelformat = FOURCC_Y10P;

    let mut frm_1080p = V4l2FrmSizeEnum::zeroed();
    frm_1080p.index = 0;
    frm_1080p.pixel_format = FOURCC_Y10P;
    frm_1080p.frmsize_type = V4L2_FRMSIZE_TYPE_DISCRETE;
    frm_1080p.size_data = [1920, 1080, 0, 0, 0, 0];

    let mut y10p_formats = BTreeMap::new();
    y10p_formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_y10p]);
    let mut y10p_bad_sizes = BTreeMap::new();
    y10p_bad_sizes.insert(FOURCC_Y10P, vec![frm_1080p]);

    let wrong_dim_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 5,
            major: VIDEO_MAJOR,
            minor: 5,
        },
        &MockV4l2Transport {
            cap: Ok(camss_cap),
            formats: y10p_formats,
            framesizes: y10p_bad_sizes,
            enum_fmt_errors: BTreeMap::new(),
            framesize_errors: BTreeMap::new(),
        },
    )
    .expect("wrong dimensions returns inconclusive report");
    assert_eq!(
        wrong_dim_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(wrong_dim_report.exit_code(), 2);
    assert!(!wrong_dim_report.tracking_format_and_dimensions_compatible);

    // 3. Incomplete VIDIOC_ENUM_FRAMESIZES (EIO) must NEVER pass even when Y10P matched.
    let mut fmt_second = V4l2FmtDesc::zeroed();
    fmt_second.index = 1;
    fmt_second.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_second.pixelformat = v4l2_fourcc(b'N', b'V', b'1', b'2');

    let mut frm_cont = V4l2FrmSizeEnum::zeroed();
    frm_cont.index = 0;
    frm_cont.pixel_format = FOURCC_Y10P;
    frm_cont.frmsize_type = V4L2_FRMSIZE_TYPE_CONTINUOUS;
    frm_cont.size_data = [1, 8191, 1, 1, 8191, 1];

    let mut two_formats = BTreeMap::new();
    two_formats.insert(
        V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        vec![fmt_y10p, fmt_second],
    );
    let mut ok_y10p_sizes = BTreeMap::new();
    ok_y10p_sizes.insert(FOURCC_Y10P, vec![frm_cont]);
    let mut framesize_errors = BTreeMap::new();
    framesize_errors.insert(fmt_second.pixelformat, V4l2Errno::Io);

    let incomplete_fs_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 6,
            major: VIDEO_MAJOR,
            minor: 6,
        },
        &MockV4l2Transport {
            cap: Ok(camss_cap),
            formats: two_formats,
            framesizes: ok_y10p_sizes,
            enum_fmt_errors: BTreeMap::new(),
            framesize_errors,
        },
    )
    .expect("incomplete framesize query returns inconclusive report");
    assert_eq!(
        incomplete_fs_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(incomplete_fs_report.exit_code(), 2);
    assert!(!incomplete_fs_report.query_complete);
    assert!(
        incomplete_fs_report
            .blockers
            .iter()
            .any(|b| b.code == "video_capability_query_incomplete")
    );

    // 4. Incomplete qcom-venus query (ENUM_FMT error on capture queue) must NEVER pass.
    let mut venus_cap = V4l2Capability::zeroed();
    venus_cap.driver = copy_c_bytes(b"qcom-venus");
    venus_cap.version = (7 << 16) | (2 << 8);
    venus_cap.capabilities = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS;
    venus_cap.device_caps = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING;

    let mut fmt_out = V4l2FmtDesc::zeroed();
    fmt_out.index = 0;
    fmt_out.buf_type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    fmt_out.flags = V4L2_FMT_FLAG_COMPRESSED;
    fmt_out.pixelformat = v4l2_fourcc(b'H', b'2', b'6', b'4');

    let mut venus_formats = BTreeMap::new();
    venus_formats.insert(V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, vec![fmt_out]);
    let mut enum_fmt_errors = BTreeMap::new();
    enum_fmt_errors.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4l2Errno::Io);

    let incomplete_venus_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 33,
            major: VIDEO_MAJOR,
            minor: 33,
        },
        &MockV4l2Transport {
            cap: Ok(venus_cap),
            formats: venus_formats,
            framesizes: BTreeMap::new(),
            enum_fmt_errors,
            framesize_errors: BTreeMap::new(),
        },
    )
    .expect("incomplete venus query returns inconclusive report");
    assert_eq!(
        incomplete_venus_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(incomplete_venus_report.exit_code(), 2);
    assert!(!incomplete_venus_report.query_complete);
    assert!(!incomplete_venus_report.venus_m2m_capabilities_present);
    assert!(
        incomplete_venus_report
            .blockers
            .iter()
            .any(|b| b.code == "video_capability_query_incomplete")
    );
}

#[test]
fn video_mock_transport_unrelated_driver_privacy_redaction_and_truncation() {
    let mut cap = V4l2Capability::zeroed();
    cap.driver = copy_c_bytes(b"PRIVACY_DRV_777");
    cap.card = copy_c_bytes(b"PRIVACY_CARD_888");
    cap.bus_info = copy_c_bytes(b"usb-PRIVACY_BUS_999");
    cap.version = (6 << 16) | (12 << 8);
    cap.capabilities = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS;
    cap.device_caps = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;

    // Provide MAX_ENUM_FORMATS + 2 entries to verify bounded truncation.
    let mut many_formats = Vec::new();
    for i in 0..(MAX_ENUM_FORMATS + 2) {
        let mut f = V4l2FmtDesc::zeroed();
        f.index = i;
        f.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        f.description = copy_c_bytes(b"PRIVACY_DESC_666");
        f.pixelformat = v4l2_fourcc(b'Y', b'U', b'Y', b'V');
        many_formats.push(f);
    }

    let mut formats = BTreeMap::new();
    formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE, many_formats);

    let transport = MockV4l2Transport {
        cap: Ok(cap),
        formats,
        framesizes: BTreeMap::new(),
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 2,
            major: VIDEO_MAJOR,
            minor: 2,
        },
        &transport,
    )
    .expect("unrelated driver query returns unsupported report");

    assert_eq!(
        report.status,
        VideoInspectStatus::UnrelatedOrUnsupportedDriver
    );
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.driver_class, VideoDriverClass::OtherRedacted);
    assert_eq!(report.driver_role, VideoDriverRole::UnrelatedOrUnsupported);
    assert!(!report.query_complete);
    assert!(report.formats_truncated);
    assert!(!report.headset_identity_proven);
    assert!(!report.sensor_identity_proven);
    assert_eq!(report.formats.len(), MAX_ENUM_FORMATS as usize);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "video_enum_fmt_truncated")
    );

    let json = serde_json::to_string(&report).expect("serialize video report");
    let text = report.render_text();
    for sentinel in [
        "PRIVACY_DRV_777",
        "PRIVACY_CARD_888",
        "PRIVACY_BUS_999",
        "PRIVACY_DESC_666",
    ] {
        assert!(!json.contains(sentinel), "video JSON leaked sentinel");
        assert!(!text.contains(sentinel), "video text leaked sentinel");
    }

    // ENOTTY on VIDIOC_QUERYCAP fails cleanly with sanitized FricoError.
    let bad_transport = MockV4l2Transport {
        cap: Err(V4l2Errno::NotTty),
        formats: BTreeMap::new(),
        framesizes: BTreeMap::new(),
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let err = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 3,
            major: VIDEO_MAJOR,
            minor: 3,
        },
        &bad_transport,
    )
    .expect_err("ENOTTY querycap must fail");
    assert_eq!(err.code(), "video_querycap_unsupported");
}

#[test]
fn cli_hardware_inspect_and_video_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_frico-rs");

    // 1. Positive JSON inspect.
    let tmp_ok = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_ok.path());
    let out_json = Command::new(bin)
        .args(["--format", "json", "hardware", "inspect", "--root"])
        .arg(tmp_ok.path())
        .output()
        .expect("run frico-rs hardware inspect json");
    assert_eq!(out_json.status.code(), Some(0));
    let parsed: serde_json::Value =
        serde_json::from_slice(&out_json.stdout).expect("parse hardware inspect JSON");
    assert_eq!(parsed["status"], "compatible_snapshot");
    assert_eq!(parsed["board_compatible"], true);
    assert_eq!(parsed["installation_allowed"], false);
    assert_eq!(parsed["safety_interlock_proven"], false);
    assert_eq!(parsed["physical_hardware_verified"], false);

    // 2. Positive text inspect.
    let out_text = Command::new(bin)
        .args(["--format", "text", "hardware", "inspect", "--root"])
        .arg(tmp_ok.path())
        .output()
        .expect("run frico-rs hardware inspect text");
    assert_eq!(out_text.status.code(), Some(0));
    let stdout_text = String::from_utf8_lossy(&out_text.stdout);
    assert!(stdout_text.contains("compatible_snapshot"));
    assert!(stdout_text.contains("installation_allowed=false"));

    // 3. Unsupported board identity exits 2.
    let tmp_bad = TempDir::new().expect("create tempdir");
    populate_complete_pico4_root(tmp_bad.path());
    write_file(
        &tmp_bad
            .path()
            .join("sys/firmware/devicetree/base/compatible"),
        b"valve,deckard\0qcom,sm8650\0",
    );
    let out_bad = Command::new(bin)
        .args(["--format", "json", "hardware", "inspect", "--root"])
        .arg(tmp_bad.path())
        .output()
        .expect("run frico-rs hardware inspect blocked");
    assert_eq!(out_bad.status.code(), Some(2));
    let parsed_bad: serde_json::Value =
        serde_json::from_slice(&out_bad.stdout).expect("parse blocked JSON");
    assert_eq!(parsed_bad["status"], "blocked");
    assert_eq!(parsed_bad["board_compatible"], false);

    // 4. Invalid video device path exits 2 and redacts path from both stdout and stderr.
    let out_vid = Command::new(bin)
        .args([
            "--format",
            "json",
            "hardware",
            "video",
            "--device",
            "/tmp/PRIVACY_CLI_DEV_77777/video0",
        ])
        .output()
        .expect("run frico-rs hardware video invalid");
    assert_eq!(out_vid.status.code(), Some(2));
    let vid_stdout = String::from_utf8_lossy(&out_vid.stdout);
    let vid_stderr = String::from_utf8_lossy(&out_vid.stderr);
    assert!(!vid_stdout.contains("PRIVACY_CLI_DEV_77777"));
    assert!(!vid_stderr.contains("PRIVACY_CLI_DEV_77777"));
}

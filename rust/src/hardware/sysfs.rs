// SPDX-License-Identifier: MIT
//! Confined read-only Linux sysfs/procfs hardware telemetry driver for PICO 4.
//!
//! Reads explicitly supplied root trees using Linux `openat2(2)` with
//! `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS` so legitimate kernel class
//! symlinks (for example `/sys/class/thermal/thermal_zone* -> ../../devices/...`
//! and `/proc/device-tree -> /sys/firmware/devicetree/base`) resolve strictly
//! inside the inspected root while symlinks escaping the root fail closed.
//!
//! Attribute files are read via a streaming bounded loop that ignores
//! `stat.st_size`, because Linux sysfs/procfs attributes report page-sized or
//! zero `st_size` regardless of actual readable content.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, openat2};
use rustix::io::Errno;
use serde::Serialize;

use crate::common::{FricoError, TextRender, open_confined_dir};

/// Schema version for [`HardwareReport`].
pub const HARDWARE_REPORT_SCHEMA_VERSION: u32 = 1;

/// Exact 14 CPU/GPU TSENS thermal zones required by upstream `pico4-fan`
/// on mainline `sm8250-pico4-phoenix.dtb`.
pub const REQUIRED_TSENS_ZONES: [&str; 14] = [
    "cpu0-thermal",
    "cpu1-thermal",
    "cpu2-thermal",
    "cpu3-thermal",
    "cpu4-top-thermal",
    "cpu5-top-thermal",
    "cpu6-top-thermal",
    "cpu7-top-thermal",
    "cpu4-bottom-thermal",
    "cpu5-bottom-thermal",
    "cpu6-bottom-thermal",
    "cpu7-bottom-thermal",
    "gpu-top-thermal",
    "gpu-bottom-thermal",
];

/// Recommended PMIC die thermal zones (`qcom-spmi-temp-alarm`) on PICO 4.
pub const PMIC_THERMAL_ZONES: [&str; 3] = ["pm8150-thermal", "pm8150b-thermal", "pm8150l-thermal"];

/// Informational subsystem step-throttle zones on `sm8250-pico4-phoenix.dtb`.
pub const STEP_THROTTLE_ZONES: [&str; 7] = [
    "mem-thermal",
    "wlan-thermal",
    "video-thermal",
    "q6-hvx-thermal",
    "camera-thermal",
    "compute-thermal",
    "npu-thermal",
];

/// Minimum valid CPU/GPU TSENS temperature in millidegrees Celsius (upstream `pico4-fan`).
pub const TSENS_MIN_VALID_MC: i64 = 1;
/// Maximum valid CPU/GPU TSENS temperature in millidegrees Celsius (upstream `pico4-fan`).
pub const TSENS_MAX_VALID_MC: i64 = 110_000;
/// Overheat threshold in millidegrees Celsius (95.1 C, upstream `pico4-fan`).
pub const TSENS_OVERHEAT_MC: i64 = 95_100;
/// Advisory elevated-temperature warning threshold in millidegrees Celsius (80.0 C).
pub const TSENS_WARN_MC: i64 = 80_000;
/// PMIC die passive thermal threshold in millidegrees Celsius (95.0 C).
pub const PMIC_WARN_MC: i64 = 95_000;

/// Empty battery critical threshold in percent (upstream `battery-guard`).
pub const BATTERY_EMPTY_PCT: u8 = 1;
/// Low-battery screen-off threshold in percent when not charging (upstream `battery-guard`).
pub const BATTERY_LOW_SCREEN_OFF_PCT: u8 = 4;
/// Battery temperature advisory notice threshold in tenths of degrees Celsius (58.0 C).
pub const BATTERY_TEMP_NOTICE_DECIDEG_C: i64 = 580;
/// Battery temperature overheat shutdown threshold in tenths of degrees Celsius (59.0 C).
pub const BATTERY_TEMP_OVERHEAT_DECIDEG_C: i64 = 590;
/// Minimum physically plausible battery temperature in tenths of degrees Celsius (-50.0 C).
const BATTERY_TEMP_MIN_PLAUSIBLE_DECIDEG_C: i64 = -500;

/// Expected PICO 4 combined dual-panel DSI display mode string.
pub const EXPECTED_DSI_MODE: &str = "4320x2160";

/// Hard upper bound on entries scanned per sysfs class directory.
const MAX_CLASS_ENTRIES: usize = 256;
/// Hard byte cap for `/proc/device-tree/compatible`.
const MAX_DT_BYTES: usize = 4096;
/// Hard byte cap for single-value sysfs attribute files.
const MAX_SYSFS_ATTR_BYTES: usize = 256;
/// Hard byte cap for DRM connector `modes` attribute.
const MAX_DRM_MODES_BYTES: usize = 4096;

const FORBIDDEN_DT_SUBSTRINGS: [&str; 8] = [
    "qemu",
    "virt",
    "dummy-virt",
    "sm8650",
    "deckard",
    "kona-mtp",
    "goldfish",
    "ranchu",
];

/// Privacy-safe structured diagnostic code and static explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardwareIssue {
    /// Stable machine-readable diagnostic code.
    pub code: &'static str,
    /// Static privacy-safe description without host paths or raw file contents.
    pub message: &'static str,
}

impl HardwareIssue {
    pub(crate) const fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

/// Overall assessment status for [`HardwareReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareInspectStatus {
    /// Board identity and required PICO 4 telemetry sensors were readable and within thresholds.
    CompatibleSnapshot,
    /// Board identity was missing/unsupported, required sensors were missing/invalid, or critical limits were exceeded.
    Blocked,
}

/// Classification of the devicetree `compatible` board identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BoardIdentityStatus {
    /// Contains both `pico,phoenix` and `qcom,sm8250` with no forbidden target tokens.
    Pico4Phoenix,
    /// Readable devicetree identity, but missing required PICO 4 compatible tokens.
    UnsupportedDevice,
    /// Contains a virtualized, emulated, or foreign-headset compatible token.
    ForbiddenVirtualOrForeignTarget,
    /// Neither `/proc/device-tree/compatible` nor `/sys/firmware/devicetree/base/compatible` was present.
    Missing,
    /// Devicetree compatible node existed but could not be read safely within bounds.
    Unreadable,
}

/// Confined source location that supplied the devicetree `compatible` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTreeSource {
    /// Read from `proc/device-tree/compatible` inside the supplied root.
    ProcDeviceTree,
    /// Read from `sys/firmware/devicetree/base/compatible` inside the supplied root.
    SysFirmwareDevicetree,
}

/// Summary of PICO 4 board identity from devicetree `compatible`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BoardIdentitySummary {
    /// Classification result.
    pub status: BoardIdentityStatus,
    /// Confined location that provided the devicetree property, if readable.
    pub source: Option<DeviceTreeSource>,
    /// True if the exact token `pico,phoenix` was present.
    pub has_pico_phoenix: bool,
    /// True if the exact token `qcom,sm8250` was present.
    pub has_qcom_sm8250: bool,
    /// True if any forbidden emulator/virtual/foreign-board substring was present.
    pub has_forbidden_token: bool,
    /// Number of non-empty NUL-delimited tokens parsed (raw tokens are redacted).
    pub compatible_token_count: usize,
}

/// Single canonical thermal zone temperature reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThermalZoneReading {
    /// Canonical PICO 4 thermal zone name from the static allowlist.
    pub name: &'static str,
    /// Temperature reading in millidegrees Celsius.
    pub temp_mc: i64,
    /// True if this zone is at or above its overheat/passive warning threshold.
    pub threshold_exceeded: bool,
}

/// Summary of TSENS CPU/GPU, PMIC, and step-throttle thermal zones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThermalSummary {
    /// True if `sys/class/thermal` existed as a readable directory inside the root.
    pub thermal_class_present: bool,
    /// Expected number of required CPU/GPU TSENS zones (14).
    pub required_zone_count: usize,
    /// Number of distinct required CPU/GPU TSENS zones with valid readings.
    pub readable_required_zone_count: usize,
    /// Canonical names of required CPU/GPU TSENS zones that were absent.
    pub missing_required_zones: Vec<&'static str>,
    /// Canonical names of required CPU/GPU TSENS zones with invalid, unreadable, or duplicate readings.
    pub invalid_required_zones: Vec<&'static str>,
    /// Canonical names of required CPU/GPU TSENS zones at or above 95.1 C.
    pub overheating_required_zones: Vec<&'static str>,
    /// Minimum valid CPU/GPU TSENS temperature observed, in millidegrees Celsius.
    pub min_cpu_gpu_temp_mc: Option<i64>,
    /// Maximum valid CPU/GPU TSENS temperature observed, in millidegrees Celsius.
    pub max_cpu_gpu_temp_mc: Option<i64>,
    /// Canonical name of the hottest readable CPU/GPU TSENS zone.
    pub hottest_required_zone: Option<&'static str>,
    /// Valid readings for required CPU/GPU TSENS zones in canonical order.
    pub required_zones: Vec<ThermalZoneReading>,
    /// Valid readings for PMIC die thermal zones (`pm8150`, `pm8150b`, `pm8150l`).
    pub pmic_zones: Vec<ThermalZoneReading>,
    /// Canonical names of PMIC thermal zones that were absent or unreadable.
    pub missing_pmic_zones: Vec<&'static str>,
    /// Number of readable subsystem step-throttle zones observed.
    pub step_throttle_zone_count: usize,
    /// Count of unrecognized thermal zones encountered (raw names are redacted).
    pub unknown_zone_count: usize,
    /// Upstream `pico4-fan` overheat threshold in millidegrees Celsius.
    pub overheat_threshold_mc: i64,
    /// Upstream `pico4-fan` valid temperature range `(min, max)` in millidegrees Celsius.
    pub valid_range_mc: (i64, i64),
    /// True if directory enumeration reached the bounded scan limit.
    pub truncated_directory_scan: bool,
}

/// Valid Linux `power_supply` charge status values for PM8150B battery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryChargeStatus {
    /// Battery is actively charging.
    Charging,
    /// Battery is discharging.
    Discharging,
    /// External power attached or idle, not charging.
    NotCharging,
    /// Battery reached full charge.
    Full,
}

/// Privacy-safe classification of Linux `power_supply/battery/health`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryHealth {
    /// Normal JEITA thermal/voltage band (`Good`).
    Good,
    /// Overheat condition reported.
    Overheat,
    /// Cold condition reported.
    Cold,
    /// Warm JEITA band reported.
    Warm,
    /// Cool JEITA band reported.
    Cool,
    /// Over-voltage condition reported.
    OverVoltage,
    /// Dead battery reported.
    Dead,
    /// Driver explicitly reported `Unknown`.
    Unknown,
    /// Unrecognized health string (raw value redacted).
    OtherRedacted,
}

/// Summary of PM8150B battery telemetry under `sys/class/power_supply/battery`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatterySummary {
    /// True if `sys/class/power_supply/battery` existed as a readable directory.
    pub supply_present: bool,
    /// State of charge percentage (`0..=100`).
    pub capacity_pct: Option<u8>,
    /// Charge status enum.
    pub status: Option<BatteryChargeStatus>,
    /// Battery temperature in tenths of degrees Celsius.
    pub temp_decideg_c: Option<i64>,
    /// Optional JEITA health classification.
    pub health: Option<BatteryHealth>,
    /// Optional battery voltage in microvolts.
    pub voltage_uv: Option<i64>,
    /// Optional battery current in microamperes.
    pub current_ua: Option<i64>,
    /// Upstream `battery-guard` empty threshold in percent.
    pub empty_threshold_pct: u8,
    /// Upstream `battery-guard` screen-off low-battery threshold in percent.
    pub low_screen_off_threshold_pct: u8,
    /// Upstream `battery-guard` hot notice threshold in tenths of degrees Celsius.
    pub temp_notice_decideg_c: i64,
    /// Upstream `battery-guard` overheat shutdown threshold in tenths of degrees Celsius.
    pub temp_overheat_decideg_c: i64,
    /// True if `capacity_pct <= empty_threshold_pct`.
    pub is_empty: bool,
    /// True if `temp_decideg_c > temp_overheat_decideg_c`.
    pub is_overheat: bool,
    /// True if `temp_decideg_c` is in the advisory hot notice range (`580..=590`).
    pub is_hot_notice: bool,
}

/// Summary of the `pico4-panel` backlight node under `sys/class/backlight/pico4-panel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BacklightSummary {
    /// True if `sys/class/backlight/pico4-panel` existed as a readable directory.
    pub present: bool,
    /// Raw `bl_power` value (`0` means panel on; non-zero means panel blanked/off).
    pub bl_power: Option<i64>,
    /// Derived panel power state (`Some(true)` when `bl_power == 0`).
    pub panel_on: Option<bool>,
    /// Optional current brightness level.
    pub brightness: Option<u64>,
    /// Optional maximum brightness level.
    pub max_brightness: Option<u64>,
}

/// Summary of read-only DRM/DSI display connectors under `sys/class/drm/card*-DSI-*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisplaySummary {
    /// True if `sys/class/drm` existed as a readable directory.
    pub drm_class_present: bool,
    /// Number of `card*-DSI-*` connectors discovered.
    pub dsi_connector_count: usize,
    /// Number of DSI connectors reporting `connected`.
    pub connected_dsi_count: usize,
    /// Number of DSI connectors reporting `disconnected`.
    pub disconnected_dsi_count: usize,
    /// Number of DSI connectors reporting `unknown` or unrecognized status.
    pub unknown_status_dsi_count: usize,
    /// True if at least one connected DSI connector advertises `4320x2160` in `modes`.
    pub has_4320x2160_mode: bool,
    /// Always `true`: confirms no DRM `detect` write or modeset mutation was performed.
    pub mode_check_read_only: bool,
    /// True if directory enumeration reached the bounded scan limit.
    pub truncated_directory_scan: bool,
}

/// Complete read-only PICO 4 sysfs/procfs hardware telemetry report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardwareReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Overall verdict (`compatible_snapshot` -> exit 0, `blocked` -> exit 2).
    pub status: HardwareInspectStatus,
    /// True iff devicetree identity matches `pico,phoenix` + `qcom,sm8250` with no forbidden tokens.
    pub board_compatible: bool,
    /// True iff all required TSENS thermal zones, PM8150B battery attributes, and connected DSI display were valid.
    pub all_required_sensors_present: bool,
    /// Always `true`: confirms strictly read-only inspection.
    pub read_only_inspection: bool,
    /// True only when the caller explicitly requested literal `--root /`.
    pub root_is_filesystem_root: bool,
    /// Always `false`: a static telemetry snapshot is not a runtime thermal or battery safety interlock.
    pub safety_interlock_proven: bool,
    /// Always `false`: an offline or sysfs read does not prove physical hardware safety or live daemon health.
    pub physical_hardware_verified: bool,
    /// Always `false`: telemetry inspection never authorizes installation or flashing.
    pub installation_allowed: bool,
    /// Devicetree board identity summary.
    pub board_identity: BoardIdentitySummary,
    /// TSENS/PMIC/subsystem thermal telemetry summary.
    pub thermal: ThermalSummary,
    /// PM8150B battery telemetry summary.
    pub battery: BatterySummary,
    /// Panel backlight summary.
    pub backlight: BacklightSummary,
    /// DRM/DSI display connector summary.
    pub display: DisplaySummary,
    /// Blocking reasons that prevent a compatible verdict.
    pub blockers: Vec<HardwareIssue>,
    /// Non-blocking operational warnings and safety boundaries.
    pub warnings: Vec<HardwareIssue>,
}

impl TextRender for HardwareReport {
    fn render_text(&self) -> String {
        let mut out = String::new();
        let status_label = match self.status {
            HardwareInspectStatus::CompatibleSnapshot => "compatible_snapshot",
            HardwareInspectStatus::Blocked => "blocked",
        };
        let identity_label = match self.board_identity.status {
            BoardIdentityStatus::Pico4Phoenix => "pico4_phoenix",
            BoardIdentityStatus::UnsupportedDevice => "unsupported_device",
            BoardIdentityStatus::ForbiddenVirtualOrForeignTarget => {
                "forbidden_virtual_or_foreign_target"
            }
            BoardIdentityStatus::Missing => "missing",
            BoardIdentityStatus::Unreadable => "unreadable",
        };
        let _ = writeln!(out, "Hardware Inspection: {status_label}");
        let _ = writeln!(
            out,
            "Board identity: {identity_label} (pico,phoenix={}, qcom,sm8250={}, tokens={})",
            self.board_identity.has_pico_phoenix,
            self.board_identity.has_qcom_sm8250,
            self.board_identity.compatible_token_count,
        );
        let _ = writeln!(
            out,
            "Thermal TSENS: {}/{} readable (pmic={}, step_throttle={}, unknown_redacted={})",
            self.thermal.readable_required_zone_count,
            self.thermal.required_zone_count,
            self.thermal.pmic_zones.len(),
            self.thermal.step_throttle_zone_count,
            self.thermal.unknown_zone_count,
        );
        if let (Some(min_mc), Some(max_mc)) = (
            self.thermal.min_cpu_gpu_temp_mc,
            self.thermal.max_cpu_gpu_temp_mc,
        ) {
            let hottest = self.thermal.hottest_required_zone.unwrap_or("unknown");
            let _ = writeln!(
                out,
                "Thermal range: {}.{:01} C .. {}.{:01} C (hottest={hottest}, overheat_limit=95.1 C)",
                min_mc / 1000,
                (min_mc.abs() % 1000) / 100,
                max_mc / 1000,
                (max_mc.abs() % 1000) / 100,
            );
        }
        let batt_status = match self.battery.status {
            Some(BatteryChargeStatus::Charging) => "charging",
            Some(BatteryChargeStatus::Discharging) => "discharging",
            Some(BatteryChargeStatus::NotCharging) => "not_charging",
            Some(BatteryChargeStatus::Full) => "full",
            None => "unavailable",
        };
        let batt_cap = self
            .battery
            .capacity_pct
            .map_or_else(|| String::from("unavailable"), |v| format!("{v}%"));
        let batt_temp = self.battery.temp_decideg_c.map_or_else(
            || String::from("unavailable"),
            |v| {
                let sign = if v < 0 { "-" } else { "" };
                let abs = v.unsigned_abs();
                format!("{sign}{}.{} C", abs / 10, abs % 10)
            },
        );
        let _ = writeln!(
            out,
            "Battery PM8150B: present={}, capacity={batt_cap}, status={batt_status}, temp={batt_temp}",
            self.battery.supply_present,
        );
        let panel_state = match self.backlight.panel_on {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown",
        };
        let _ = writeln!(
            out,
            "Backlight pico4-panel: present={}, panel={panel_state}",
            self.backlight.present,
        );
        let _ = writeln!(
            out,
            "Display DRM/DSI: connectors={}, connected={}, mode_4320x2160={}",
            self.display.dsi_connector_count,
            self.display.connected_dsi_count,
            self.display.has_4320x2160_mode,
        );
        let _ = writeln!(
            out,
            "Boundaries: read_only=true, root_is_filesystem_root={}, safety_interlock_proven=false, physical_hardware_verified=false, installation_allowed=false",
            self.root_is_filesystem_root,
        );
        if !self.blockers.is_empty() {
            let _ = writeln!(out, "Blockers ({}):", self.blockers.len());
            for issue in &self.blockers {
                let _ = writeln!(out, "  - [{}] {}", issue.code, issue.message);
            }
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out, "Warnings ({}):", self.warnings.len());
            for issue in &self.warnings {
                let _ = writeln!(out, "  - [{}] {}", issue.code, issue.message);
            }
        }
        out
    }

    fn exit_code(&self) -> u8 {
        match self.status {
            HardwareInspectStatus::CompatibleSnapshot => 0,
            HardwareInspectStatus::Blocked => 2,
        }
    }
}

pub(super) enum SysfsRead {
    Bytes(Vec<u8>),
    Missing,
    TooLarge,
    NotRegularFile,
    ConfinedViolation,
    Unreadable,
}

enum SysfsDirOpen {
    Opened(OwnedFd),
    Missing,
    Unreadable,
}

/// Open the explicitly requested inspection root strictly read-only.
///
/// Permits ONLY the exact literal path `"/"` as a direct read-only special case
/// for explicit real-system diagnostics (`common::open_confined_dir` intentionally
/// refuses `"/"` for other offline commands). All other paths — including `"//"`,
/// `"/."`, `"/.."`, and offline fixture roots — delegate unchanged to
/// [`open_confined_dir`].
pub fn open_hardware_inspect_root(root: &Path) -> Result<(OwnedFd, bool), FricoError> {
    if root.as_os_str() == "/" {
        let flags = OFlags::RDONLY
            | OFlags::DIRECTORY
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | OFlags::NONBLOCK;
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let fd = rustix::io::retry_on_intr(|| openat2(CWD, "/", flags, Mode::empty(), resolve))
            .map_err(|err| match err {
                Errno::NOSYS => FricoError::new(
                    "openat2_unsupported",
                    "kernel openat2 confinement is unavailable on this host",
                ),
                _ => FricoError::new(
                    "root_open_failed",
                    "failed to open explicit filesystem root read-only",
                ),
            })?;
        let st = fstat(fd.as_fd()).map_err(|_| {
            FricoError::new(
                "root_stat_failed",
                "failed to stat opened filesystem root descriptor",
            )
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(FricoError::new(
                "root_not_directory",
                "opened filesystem root is not a directory",
            ));
        }
        return Ok((fd, true));
    }

    let fd = open_confined_dir(root)?;
    Ok((fd, false))
}

/// Inspect a PICO 4 sysfs/procfs root tree strictly read-only and confined via `openat2`.
pub(crate) fn inspect_root(root: &Path) -> Result<HardwareReport, FricoError> {
    let (root_fd, root_is_filesystem_root) = open_hardware_inspect_root(root)?;
    inspect_root_fd(root_fd.as_fd(), root_is_filesystem_root)
}

/// Inspect an already-opened confined root descriptor strictly read-only.
pub fn inspect_root_fd(
    root_fd: BorrowedFd<'_>,
    root_is_filesystem_root: bool,
) -> Result<HardwareReport, FricoError> {
    let mut blockers = Vec::new();
    let mut warnings = vec![HardwareIssue::new(
        "not_a_safety_interlock",
        "Read-only sysfs telemetry is not a hardware safety interlock, physical proof, or live daemon verification; installation remains disallowed.",
    )];

    let board_identity = inspect_board_identity(root_fd, &mut blockers)?;
    let thermal = inspect_thermal_zones(root_fd, &mut blockers, &mut warnings)?;
    let backlight = inspect_backlight(root_fd, &mut warnings)?;
    let battery = inspect_battery(root_fd, backlight.panel_on, &mut blockers, &mut warnings)?;
    let display = inspect_display(root_fd, &mut blockers, &mut warnings)?;

    let board_compatible = board_identity.status == BoardIdentityStatus::Pico4Phoenix;
    let all_required_sensors_present = thermal.readable_required_zone_count
        == REQUIRED_TSENS_ZONES.len()
        && thermal.invalid_required_zones.is_empty()
        && battery.supply_present
        && battery.capacity_pct.is_some()
        && battery.status.is_some()
        && battery.temp_decideg_c.is_some()
        && display.connected_dsi_count > 0
        && display.has_4320x2160_mode;

    let status = if blockers.is_empty() && board_compatible && all_required_sensors_present {
        HardwareInspectStatus::CompatibleSnapshot
    } else {
        HardwareInspectStatus::Blocked
    };

    Ok(HardwareReport {
        schema_version: HARDWARE_REPORT_SCHEMA_VERSION,
        status,
        board_compatible,
        all_required_sensors_present,
        read_only_inspection: true,
        root_is_filesystem_root,
        safety_interlock_proven: false,
        physical_hardware_verified: false,
        installation_allowed: false,
        board_identity,
        thermal,
        battery,
        backlight,
        display,
        blockers,
        warnings,
    })
}

fn open_in_root_dir(root_fd: BorrowedFd<'_>, rel_path: &str) -> Result<SysfsDirOpen, FricoError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    match open_sysfs_path(root_fd, rel_path, flags, resolve) {
        Ok(fd) => Ok(SysfsDirOpen::Opened(fd)),
        Err(Errno::NOSYS) => Err(FricoError::new(
            "openat2_unsupported",
            "kernel openat2 IN_ROOT confinement is unavailable on this host",
        )),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(SysfsDirOpen::Missing),
        Err(_) => Ok(SysfsDirOpen::Unreadable),
    }
}

fn read_in_root_file(
    root_fd: BorrowedFd<'_>,
    rel_path: &str,
    max_bytes: usize,
) -> Result<SysfsRead, FricoError> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    let fd = match open_sysfs_path(root_fd, rel_path, flags, resolve) {
        Ok(fd) => fd,
        Err(Errno::NOSYS) => {
            return Err(FricoError::new(
                "openat2_unsupported",
                "kernel openat2 IN_ROOT confinement is unavailable on this host",
            ));
        }
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(SysfsRead::Missing),
        Err(Errno::LOOP | Errno::XDEV) => return Ok(SysfsRead::ConfinedViolation),
        Err(_) => return Ok(SysfsRead::Unreadable),
    };

    Ok(read_regular_attribute(fd.as_fd(), max_bytes))
}

pub(super) fn open_sysfs_path(
    root: BorrowedFd<'_>,
    path: &str,
    flags: OFlags,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    let open = || rustix::io::retry_on_intr(|| openat2(root, path, flags, Mode::empty(), resolve));
    // Linux can return EAGAIN when a concurrent rename prevents it from
    // proving a scoped `..` lookup stays confined. Retry with the same flags.
    for _ in 0..3 {
        match open() {
            Err(Errno::AGAIN) => {}
            result => return result,
        }
    }
    open()
}

pub(super) fn read_regular_attribute(fd: BorrowedFd<'_>, max_bytes: usize) -> SysfsRead {
    let Ok(stat) = fstat(fd) else {
        return SysfsRead::Unreadable;
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return SysfsRead::NotRegularFile;
    }

    // Stream-read up to max_bytes without relying on stat.st_size (sysfs/procfs
    // attributes commonly report 4096 or 0 regardless of actual content length).
    let mut out = Vec::new();
    let mut chunk = [0_u8; 512];
    loop {
        match rustix::io::retry_on_intr(|| rustix::io::read(fd, &mut chunk[..])) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if n > remaining {
                    return SysfsRead::TooLarge;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return SysfsRead::Unreadable,
        }
    }
    SysfsRead::Bytes(out)
}

fn list_in_root_dir(
    root_fd: BorrowedFd<'_>,
    rel_path: &str,
) -> Result<(bool, Vec<String>, bool), FricoError> {
    let dir_fd = match open_in_root_dir(root_fd, rel_path)? {
        SysfsDirOpen::Opened(fd) => fd,
        SysfsDirOpen::Missing | SysfsDirOpen::Unreadable => return Ok((false, Vec::new(), false)),
    };
    let Ok(dir) = Dir::new(dir_fd) else {
        return Ok((false, Vec::new(), false));
    };

    let mut entries = Vec::new();
    let mut truncated = false;
    for item in dir {
        let Ok(entry) = item else {
            continue;
        };
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name == "." || name == ".." {
            continue;
        }
        if entries.len() >= MAX_CLASS_ENTRIES {
            truncated = true;
            break;
        }
        entries.push(name.to_owned());
    }
    entries.sort();
    Ok((true, entries, truncated))
}

fn parse_trimmed_utf8(read: SysfsRead) -> Option<String> {
    match read {
        SysfsRead::Bytes(bytes) => std::str::from_utf8(&bytes)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        _ => None,
    }
}

fn parse_i64_attr(read: SysfsRead) -> Option<i64> {
    parse_trimmed_utf8(read).and_then(|s| s.parse::<i64>().ok())
}

fn parse_u64_attr(read: SysfsRead) -> Option<u64> {
    parse_trimmed_utf8(read).and_then(|s| s.parse::<u64>().ok())
}

fn inspect_board_identity(
    root_fd: BorrowedFd<'_>,
    blockers: &mut Vec<HardwareIssue>,
) -> Result<BoardIdentitySummary, FricoError> {
    let (source, read_res) =
        match read_in_root_file(root_fd, "proc/device-tree/compatible", MAX_DT_BYTES)? {
            SysfsRead::Missing => match open_in_root_dir(root_fd, "proc/device-tree")? {
                SysfsDirOpen::Missing => (
                    Some(DeviceTreeSource::SysFirmwareDevicetree),
                    read_in_root_file(
                        root_fd,
                        "sys/firmware/devicetree/base/compatible",
                        MAX_DT_BYTES,
                    )?,
                ),
                SysfsDirOpen::Opened(_) | SysfsDirOpen::Unreadable => {
                    (Some(DeviceTreeSource::ProcDeviceTree), SysfsRead::Missing)
                }
            },
            other => (Some(DeviceTreeSource::ProcDeviceTree), other),
        };

    let raw = match read_res {
        SysfsRead::Bytes(bytes) => bytes,
        SysfsRead::Missing => {
            blockers.push(HardwareIssue::new(
                "board_identity_missing",
                "Required devicetree compatible property is missing under the supplied root.",
            ));
            return Ok(BoardIdentitySummary {
                status: BoardIdentityStatus::Missing,
                source: None,
                has_pico_phoenix: false,
                has_qcom_sm8250: false,
                has_forbidden_token: false,
                compatible_token_count: 0,
            });
        }
        SysfsRead::TooLarge
        | SysfsRead::NotRegularFile
        | SysfsRead::ConfinedViolation
        | SysfsRead::Unreadable => {
            blockers.push(HardwareIssue::new(
                "board_identity_unreadable",
                "Devicetree compatible node is unreadable, oversized, non-regular, or violates root confinement.",
            ));
            return Ok(BoardIdentitySummary {
                status: BoardIdentityStatus::Unreadable,
                source,
                has_pico_phoenix: false,
                has_qcom_sm8250: false,
                has_forbidden_token: false,
                compatible_token_count: 0,
            });
        }
    };

    let mut has_pico_phoenix = false;
    let mut has_qcom_sm8250 = false;
    let mut has_forbidden_token = false;
    let mut compatible_token_count: usize = 0;

    for slice in raw.split(|&b| b == 0) {
        if slice.is_empty() {
            continue;
        }
        let Ok(token) = std::str::from_utf8(slice) else {
            blockers.push(HardwareIssue::new(
                "board_identity_unreadable",
                "Devicetree compatible property contains non-UTF-8 bytes.",
            ));
            return Ok(BoardIdentitySummary {
                status: BoardIdentityStatus::Unreadable,
                source,
                has_pico_phoenix: false,
                has_qcom_sm8250: false,
                has_forbidden_token: false,
                compatible_token_count: 0,
            });
        };
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        compatible_token_count = compatible_token_count.saturating_add(1);
        if trimmed == "pico,phoenix" {
            has_pico_phoenix = true;
        }
        if trimmed == "qcom,sm8250" {
            has_qcom_sm8250 = true;
        }
        let lower = trimmed.to_ascii_lowercase();
        if FORBIDDEN_DT_SUBSTRINGS
            .iter()
            .any(|bad| lower.contains(bad))
        {
            has_forbidden_token = true;
        }
    }

    let status = if compatible_token_count == 0 {
        blockers.push(HardwareIssue::new(
            "board_identity_unreadable",
            "Devicetree compatible property is empty.",
        ));
        BoardIdentityStatus::Unreadable
    } else if has_forbidden_token {
        blockers.push(HardwareIssue::new(
            "board_identity_forbidden_target",
            "Devicetree compatible identity matches a virtualized, emulated, or foreign target.",
        ));
        BoardIdentityStatus::ForbiddenVirtualOrForeignTarget
    } else if has_pico_phoenix && has_qcom_sm8250 {
        BoardIdentityStatus::Pico4Phoenix
    } else {
        blockers.push(HardwareIssue::new(
            "board_identity_mismatch",
            "Devicetree compatible identity does not include both pico,phoenix and qcom,sm8250.",
        ));
        BoardIdentityStatus::UnsupportedDevice
    };

    Ok(BoardIdentitySummary {
        status,
        source,
        has_pico_phoenix,
        has_qcom_sm8250,
        has_forbidden_token,
        compatible_token_count,
    })
}

fn is_thermal_zone_entry(name: &str) -> bool {
    name.strip_prefix("thermal_zone").is_some_and(|rest| {
        !rest.is_empty() && rest.len() <= 6 && rest.bytes().all(|b| b.is_ascii_digit())
    })
}

fn canonical_required_zone(raw_type: &str) -> Option<&'static str> {
    REQUIRED_TSENS_ZONES
        .iter()
        .copied()
        .find(|&candidate| candidate == raw_type)
}

fn canonical_pmic_zone(raw_type: &str) -> Option<&'static str> {
    PMIC_THERMAL_ZONES
        .iter()
        .copied()
        .find(|&candidate| candidate == raw_type)
}

fn is_step_throttle_zone(raw_type: &str) -> bool {
    STEP_THROTTLE_ZONES.contains(&raw_type)
}

fn inspect_thermal_zones(
    root_fd: BorrowedFd<'_>,
    blockers: &mut Vec<HardwareIssue>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<ThermalSummary, FricoError> {
    let (present, entries, truncated) = list_in_root_dir(root_fd, "sys/class/thermal")?;
    if !present {
        blockers.push(HardwareIssue::new(
            "thermal_class_unavailable",
            "sys/class/thermal is missing or unreadable under the supplied root.",
        ));
        return Ok(ThermalSummary {
            thermal_class_present: false,
            required_zone_count: REQUIRED_TSENS_ZONES.len(),
            readable_required_zone_count: 0,
            missing_required_zones: REQUIRED_TSENS_ZONES.to_vec(),
            invalid_required_zones: Vec::new(),
            overheating_required_zones: Vec::new(),
            min_cpu_gpu_temp_mc: None,
            max_cpu_gpu_temp_mc: None,
            hottest_required_zone: None,
            required_zones: Vec::new(),
            pmic_zones: Vec::new(),
            missing_pmic_zones: PMIC_THERMAL_ZONES.to_vec(),
            step_throttle_zone_count: 0,
            unknown_zone_count: 0,
            overheat_threshold_mc: TSENS_OVERHEAT_MC,
            valid_range_mc: (TSENS_MIN_VALID_MC, TSENS_MAX_VALID_MC),
            truncated_directory_scan: false,
        });
    }

    if truncated {
        warnings.push(HardwareIssue::new(
            "thermal_scan_truncated",
            "sys/class/thermal directory scan reached the bounded entry limit; some zones may have been skipped.",
        ));
    }

    let mut matched_required: BTreeMap<&'static str, i64> = BTreeMap::new();
    let mut invalid_required_set: BTreeSet<&'static str> = BTreeSet::new();
    let mut matched_pmic: BTreeMap<&'static str, i64> = BTreeMap::new();
    let mut matched_step: BTreeSet<&'static str> = BTreeSet::new();
    let mut unknown_zone_count: usize = 0;

    for entry_name in entries {
        if !is_thermal_zone_entry(&entry_name) {
            continue;
        }
        let type_rel = format!("sys/class/thermal/{entry_name}/type");
        let temp_rel = format!("sys/class/thermal/{entry_name}/temp");
        let Some(zone_type) =
            parse_trimmed_utf8(read_in_root_file(root_fd, &type_rel, MAX_SYSFS_ATTR_BYTES)?)
        else {
            unknown_zone_count = unknown_zone_count.saturating_add(1);
            continue;
        };
        let temp_val = parse_i64_attr(read_in_root_file(root_fd, &temp_rel, MAX_SYSFS_ATTR_BYTES)?);

        if let Some(req_name) = canonical_required_zone(&zone_type) {
            match temp_val {
                Some(t) if (TSENS_MIN_VALID_MC..=TSENS_MAX_VALID_MC).contains(&t) => {
                    if matched_required.contains_key(req_name) {
                        invalid_required_set.insert(req_name);
                    } else {
                        matched_required.insert(req_name, t);
                    }
                }
                _ => {
                    invalid_required_set.insert(req_name);
                }
            }
        } else if let Some(pmic_name) = canonical_pmic_zone(&zone_type) {
            if let Some(t) = temp_val.filter(|&t| (TSENS_MIN_VALID_MC..=200_000).contains(&t)) {
                matched_pmic.entry(pmic_name).or_insert(t);
            }
        } else if is_step_throttle_zone(&zone_type) {
            if let (Some(canonical_step), Some(_)) = (
                STEP_THROTTLE_ZONES
                    .iter()
                    .copied()
                    .find(|&s| s == zone_type),
                temp_val,
            ) {
                matched_step.insert(canonical_step);
            }
        } else {
            unknown_zone_count = unknown_zone_count.saturating_add(1);
        }
    }

    let mut missing_required_zones = Vec::new();
    let mut invalid_required_zones = Vec::new();
    let mut overheating_required_zones = Vec::new();
    let mut required_zones = Vec::new();
    let mut min_temp: Option<i64> = None;
    let mut max_temp: Option<i64> = None;
    let mut hottest_zone: Option<&'static str> = None;
    let mut any_warm = false;

    for &zone in &REQUIRED_TSENS_ZONES {
        if invalid_required_set.contains(zone) {
            invalid_required_zones.push(zone);
            continue;
        }
        let Some(&temp_mc) = matched_required.get(zone) else {
            missing_required_zones.push(zone);
            continue;
        };
        let overheat = temp_mc >= TSENS_OVERHEAT_MC;
        if overheat {
            overheating_required_zones.push(zone);
        } else if temp_mc >= TSENS_WARN_MC {
            any_warm = true;
        }
        min_temp = Some(min_temp.map_or(temp_mc, |cur| cur.min(temp_mc)));
        if max_temp.is_none_or(|cur| temp_mc > cur) {
            max_temp = Some(temp_mc);
            hottest_zone = Some(zone);
        }
        required_zones.push(ThermalZoneReading {
            name: zone,
            temp_mc,
            threshold_exceeded: overheat,
        });
    }

    let mut pmic_zones = Vec::new();
    let mut missing_pmic_zones = Vec::new();
    let mut any_pmic_hot = false;
    for &zone in &PMIC_THERMAL_ZONES {
        if let Some(&temp_mc) = matched_pmic.get(zone) {
            let hot = temp_mc >= PMIC_WARN_MC;
            if hot {
                any_pmic_hot = true;
            }
            pmic_zones.push(ThermalZoneReading {
                name: zone,
                temp_mc,
                threshold_exceeded: hot,
            });
        } else {
            missing_pmic_zones.push(zone);
        }
    }

    if !missing_required_zones.is_empty() {
        blockers.push(HardwareIssue::new(
            "missing_required_tsens_zones",
            "One or more of the 14 required CPU/GPU TSENS thermal zones are missing.",
        ));
    }
    if !invalid_required_zones.is_empty() {
        blockers.push(HardwareIssue::new(
            "invalid_tsens_reading",
            "One or more required CPU/GPU TSENS thermal zones are unreadable, out of valid range (1..=110000 mC), or duplicated.",
        ));
    }
    if !overheating_required_zones.is_empty() {
        blockers.push(HardwareIssue::new(
            "tsens_overheat_threshold_reached",
            "At least one CPU/GPU TSENS sensor reached or exceeded the 95.1 C upstream overheat threshold.",
        ));
    } else if any_warm {
        warnings.push(HardwareIssue::new(
            "tsens_elevated_temperature",
            "At least one CPU/GPU TSENS sensor is at or above 80.0 C (approaching throttle/overheat thresholds).",
        ));
    }
    if !missing_pmic_zones.is_empty() {
        warnings.push(HardwareIssue::new(
            "pmic_thermal_zones_incomplete",
            "One or more PM8150/PM8150B/PM8150L PMIC die thermal zones are absent or unreadable.",
        ));
    }
    if any_pmic_hot {
        warnings.push(HardwareIssue::new(
            "pmic_temperature_elevated",
            "At least one PMIC die thermal zone reached or exceeded 95.0 C.",
        ));
    }

    Ok(ThermalSummary {
        thermal_class_present: true,
        required_zone_count: REQUIRED_TSENS_ZONES.len(),
        readable_required_zone_count: required_zones.len(),
        missing_required_zones,
        invalid_required_zones,
        overheating_required_zones,
        min_cpu_gpu_temp_mc: min_temp,
        max_cpu_gpu_temp_mc: max_temp,
        hottest_required_zone: hottest_zone,
        required_zones,
        pmic_zones,
        missing_pmic_zones,
        step_throttle_zone_count: matched_step.len(),
        unknown_zone_count,
        overheat_threshold_mc: TSENS_OVERHEAT_MC,
        valid_range_mc: (TSENS_MIN_VALID_MC, TSENS_MAX_VALID_MC),
        truncated_directory_scan: truncated,
    })
}

fn inspect_backlight(
    root_fd: BorrowedFd<'_>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<BacklightSummary, FricoError> {
    let present = matches!(
        open_in_root_dir(root_fd, "sys/class/backlight/pico4-panel")?,
        SysfsDirOpen::Opened(_)
    );
    if !present {
        warnings.push(HardwareIssue::new(
            "backlight_node_missing",
            "sys/class/backlight/pico4-panel is absent; upstream battery-guard treats panel as on and disables <=4% screen-off shutdown.",
        ));
        return Ok(BacklightSummary {
            present: false,
            bl_power: None,
            panel_on: None,
            brightness: None,
            max_brightness: None,
        });
    }

    let bl_power = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/backlight/pico4-panel/bl_power",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let panel_on = bl_power.map(|v| v == 0);
    if bl_power.is_none() {
        warnings.push(HardwareIssue::new(
            "backlight_bl_power_unreadable",
            "sys/class/backlight/pico4-panel/bl_power is missing or invalid; upstream battery-guard falls back to treating panel as on.",
        ));
    }

    let brightness = parse_u64_attr(read_in_root_file(
        root_fd,
        "sys/class/backlight/pico4-panel/brightness",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let max_brightness = parse_u64_attr(read_in_root_file(
        root_fd,
        "sys/class/backlight/pico4-panel/max_brightness",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    if brightness
        .zip(max_brightness)
        .is_some_and(|(b, max_b)| max_b == 0 || b > max_b)
    {
        warnings.push(HardwareIssue::new(
            "backlight_brightness_out_of_range",
            "Panel backlight brightness exceeds max_brightness or max_brightness is zero.",
        ));
    }

    Ok(BacklightSummary {
        present: true,
        bl_power,
        panel_on,
        brightness,
        max_brightness,
    })
}

fn parse_battery_status(raw: Option<String>) -> Option<BatteryChargeStatus> {
    match raw.as_deref() {
        Some("Charging") => Some(BatteryChargeStatus::Charging),
        Some("Discharging") => Some(BatteryChargeStatus::Discharging),
        Some("Not charging") => Some(BatteryChargeStatus::NotCharging),
        Some("Full") => Some(BatteryChargeStatus::Full),
        _ => None,
    }
}

fn parse_battery_health(raw: Option<String>) -> Option<BatteryHealth> {
    let text = raw?;
    Some(match text.as_str() {
        "Good" => BatteryHealth::Good,
        "Overheat" => BatteryHealth::Overheat,
        "Cold" => BatteryHealth::Cold,
        "Warm" => BatteryHealth::Warm,
        "Cool" => BatteryHealth::Cool,
        "Over voltage" => BatteryHealth::OverVoltage,
        "Dead" => BatteryHealth::Dead,
        "Unknown" => BatteryHealth::Unknown,
        _ => BatteryHealth::OtherRedacted,
    })
}

fn inspect_battery(
    root_fd: BorrowedFd<'_>,
    panel_on: Option<bool>,
    blockers: &mut Vec<HardwareIssue>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<BatterySummary, FricoError> {
    let present = matches!(
        open_in_root_dir(root_fd, "sys/class/power_supply/battery")?,
        SysfsDirOpen::Opened(_)
    );
    if !present {
        blockers.push(HardwareIssue::new(
            "battery_supply_unavailable",
            "sys/class/power_supply/battery is missing or unreadable under the supplied root.",
        ));
        return Ok(BatterySummary {
            supply_present: false,
            capacity_pct: None,
            status: None,
            temp_decideg_c: None,
            health: None,
            voltage_uv: None,
            current_ua: None,
            empty_threshold_pct: BATTERY_EMPTY_PCT,
            low_screen_off_threshold_pct: BATTERY_LOW_SCREEN_OFF_PCT,
            temp_notice_decideg_c: BATTERY_TEMP_NOTICE_DECIDEG_C,
            temp_overheat_decideg_c: BATTERY_TEMP_OVERHEAT_DECIDEG_C,
            is_empty: false,
            is_overheat: false,
            is_hot_notice: false,
        });
    }

    let capacity_raw = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/capacity",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let capacity_pct = capacity_raw.and_then(|v| {
        if (0..=100).contains(&v) {
            u8::try_from(v).ok()
        } else {
            None
        }
    });
    if capacity_pct.is_none() {
        blockers.push(HardwareIssue::new(
            "battery_capacity_invalid",
            "PM8150B battery capacity is missing, unreadable, or outside 0..=100%.",
        ));
    }

    let status = parse_battery_status(parse_trimmed_utf8(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/status",
        MAX_SYSFS_ATTR_BYTES,
    )?));
    if status.is_none() {
        blockers.push(HardwareIssue::new(
            "battery_status_invalid",
            "PM8150B battery status is missing or not a recognized power_supply charge status.",
        ));
    }

    let temp_raw = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/temp",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let temp_decideg_c = temp_raw.filter(|&t| t >= BATTERY_TEMP_MIN_PLAUSIBLE_DECIDEG_C);
    if temp_decideg_c.is_none() {
        blockers.push(HardwareIssue::new(
            "battery_temp_invalid",
            "PM8150B battery temperature is missing, unreadable, or below plausible physical range.",
        ));
    }

    let health = parse_battery_health(parse_trimmed_utf8(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/health",
        MAX_SYSFS_ATTR_BYTES,
    )?));
    let voltage_uv = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/voltage_now",
        MAX_SYSFS_ATTR_BYTES,
    )?);
    let current_ua = parse_i64_attr(read_in_root_file(
        root_fd,
        "sys/class/power_supply/battery/current_now",
        MAX_SYSFS_ATTR_BYTES,
    )?);

    let is_empty = capacity_pct.is_some_and(|c| c <= BATTERY_EMPTY_PCT);
    if is_empty {
        blockers.push(HardwareIssue::new(
            "battery_empty_threshold",
            "Battery capacity is at or below the 1% upstream empty shutdown threshold.",
        ));
    } else if capacity_pct.is_some_and(|c| c <= BATTERY_LOW_SCREEN_OFF_PCT)
        && status != Some(BatteryChargeStatus::Charging)
    {
        if panel_on == Some(false) {
            warnings.push(HardwareIssue::new(
                "battery_low_screen_off_condition",
                "Battery capacity is <=4% while not charging and panel is off (upstream battery-guard shutdown condition).",
            ));
        } else {
            warnings.push(HardwareIssue::new(
                "battery_low_capacity",
                "Battery capacity is <=4% while not charging (upstream screen-off shutdown threshold).",
            ));
        }
    }

    let is_overheat = temp_decideg_c.is_some_and(|t| t > BATTERY_TEMP_OVERHEAT_DECIDEG_C);
    let is_hot_notice = temp_decideg_c.is_some_and(|t| {
        (BATTERY_TEMP_NOTICE_DECIDEG_C..=BATTERY_TEMP_OVERHEAT_DECIDEG_C).contains(&t)
    });
    if is_overheat {
        blockers.push(HardwareIssue::new(
            "battery_overheat_threshold",
            "Battery temperature exceeded the 59.0 C upstream overheat shutdown threshold.",
        ));
    } else if is_hot_notice {
        warnings.push(HardwareIssue::new(
            "battery_hot_notice",
            "Battery temperature reached the 58.0 C advisory notice threshold (shutdown above 59.0 C).",
        ));
    }

    if health.is_some_and(|h| h != BatteryHealth::Good) {
        warnings.push(HardwareIssue::new(
            "battery_health_non_good",
            "Battery power_supply health is outside the Good JEITA band.",
        ));
    }

    Ok(BatterySummary {
        supply_present: true,
        capacity_pct,
        status,
        temp_decideg_c,
        health,
        voltage_uv,
        current_ua,
        empty_threshold_pct: BATTERY_EMPTY_PCT,
        low_screen_off_threshold_pct: BATTERY_LOW_SCREEN_OFF_PCT,
        temp_notice_decideg_c: BATTERY_TEMP_NOTICE_DECIDEG_C,
        temp_overheat_decideg_c: BATTERY_TEMP_OVERHEAT_DECIDEG_C,
        is_empty,
        is_overheat,
        is_hot_notice,
    })
}

fn is_dsi_connector_entry(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("card") else {
        return false;
    };
    let Some((card_num, dsi_num)) = rest.split_once("-DSI-") else {
        return false;
    };
    !card_num.is_empty()
        && card_num.len() <= 4
        && card_num.bytes().all(|b| b.is_ascii_digit())
        && !dsi_num.is_empty()
        && dsi_num.len() <= 4
        && dsi_num.bytes().all(|b| b.is_ascii_digit())
}

fn inspect_display(
    root_fd: BorrowedFd<'_>,
    blockers: &mut Vec<HardwareIssue>,
    warnings: &mut Vec<HardwareIssue>,
) -> Result<DisplaySummary, FricoError> {
    let (present, entries, truncated) = list_in_root_dir(root_fd, "sys/class/drm")?;
    if !present {
        blockers.push(HardwareIssue::new(
            "drm_class_unavailable",
            "sys/class/drm is missing or unreadable under the supplied root.",
        ));
        return Ok(DisplaySummary {
            drm_class_present: false,
            dsi_connector_count: 0,
            connected_dsi_count: 0,
            disconnected_dsi_count: 0,
            unknown_status_dsi_count: 0,
            has_4320x2160_mode: false,
            mode_check_read_only: true,
            truncated_directory_scan: false,
        });
    }

    if truncated {
        warnings.push(HardwareIssue::new(
            "drm_scan_truncated",
            "sys/class/drm directory scan reached the bounded entry limit; some connectors may have been skipped.",
        ));
    }

    let mut dsi_connector_count: usize = 0;
    let mut connected_dsi_count: usize = 0;
    let mut disconnected_dsi_count: usize = 0;
    let mut unknown_status_dsi_count: usize = 0;
    let mut has_4320x2160_mode = false;

    for entry_name in entries {
        if !is_dsi_connector_entry(&entry_name) {
            continue;
        }
        dsi_connector_count = dsi_connector_count.saturating_add(1);
        let status_rel = format!("sys/class/drm/{entry_name}/status");
        let status_val = parse_trimmed_utf8(read_in_root_file(
            root_fd,
            &status_rel,
            MAX_SYSFS_ATTR_BYTES,
        )?);
        match status_val.as_deref() {
            Some("connected") => {
                connected_dsi_count = connected_dsi_count.saturating_add(1);
                let modes_rel = format!("sys/class/drm/{entry_name}/modes");
                let has_mode = parse_trimmed_utf8(read_in_root_file(
                    root_fd,
                    &modes_rel,
                    MAX_DRM_MODES_BYTES,
                )?)
                .is_some_and(|modes_text| {
                    modes_text
                        .lines()
                        .any(|line| line.trim() == EXPECTED_DSI_MODE)
                });
                if has_mode {
                    has_4320x2160_mode = true;
                }
            }
            Some("disconnected") => {
                disconnected_dsi_count = disconnected_dsi_count.saturating_add(1);
            }
            _ => {
                unknown_status_dsi_count = unknown_status_dsi_count.saturating_add(1);
            }
        }
    }

    if dsi_connector_count == 0 {
        blockers.push(HardwareIssue::new(
            "dsi_connector_missing",
            "No DRM DSI connector (card*-DSI-*) was found under sys/class/drm.",
        ));
    } else if connected_dsi_count == 0 {
        blockers.push(HardwareIssue::new(
            "dsi_connector_not_connected",
            "No DRM DSI connector reports connected status.",
        ));
    } else if !has_4320x2160_mode {
        blockers.push(HardwareIssue::new(
            "dsi_expected_mode_missing",
            "Connected DRM DSI connector does not advertise the expected 4320x2160 panel mode.",
        ));
    } else {
        warnings.push(HardwareIssue::new(
            "dsi_mode_check_read_only",
            "Read-only DRM modes check confirms 4320x2160 presence only; it does not verify refresh rate or active scanout.",
        ));
    }

    Ok(DisplaySummary {
        drm_class_present: true,
        dsi_connector_count,
        connected_dsi_count,
        disconnected_dsi_count,
        unknown_status_dsi_count,
        has_4320x2160_mode,
        mode_check_read_only: true,
        truncated_directory_scan: truncated,
    })
}

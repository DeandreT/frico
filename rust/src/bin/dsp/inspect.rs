// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::FileType;
use serde::Serialize;

use crate::Subsystem;
use crate::root::{Node, Root, SCAN_LIMIT, SENSOR_LIMIT, Status};

const BOARD_MATCH: Status = "pico_phoenix_sm8250";
const SOC_MATCH: Status = "matched_pico4_sm8250";
const BOARD_PROC: &str = "proc/device-tree/compatible";
const BOARD_SYSFS: &str = "sys/firmware/devicetree/base/compatible";
const RPROC: &str = "sys/class/remoteproc";
const RECOVERY_SYSFS: &str = "/sys/class/remoteproc/*/recovery";
const RECOVERY_DEBUGFS: &str = "/sys/kernel/debug/remoteproc/*/recovery";
const PLATFORM_DRIVERS: &str = "sys/bus/platform/drivers";
const VA_MACRO_DEVICE: &str = "sys/bus/platform/devices/3370000.codec";
const VA_MACRO_DRIVER: &str = "va_macro";
const Q6_CAL_DEVICE: &str =
    "sys/bus/platform/devices/17300000.remoteproc:glink-edge:apr:service@8:calibration";
const Q6_CAL_DRIVER: &str = "pico4-q6-calibration";
const ALSA_ASOUND_DIR: &str = "proc/asound";
const ALSA_PICO4_CARD: &str = "proc/asound/PICO4";
const ALSA_PICO4_ID: &str = "PICO4";
const SENSOR_DIR: &str = "usr/share/qcom/pico4/sensors";
const PICO4_DIR: &str = "usr/share/qcom/pico4";
const CHECK_NOTE: &str = "Read-only check inspects static files, headers, and kernel state nodes only; never boots DSPs or proves live hardware.";
const PREPARE_NOTE: &str = "Prepared private SLPI runtime root with translated socinfo files and confined sensor symlinks only.";

#[derive(Clone, Copy)]
enum Kind {
    File,
    Exec,
    FlatDir,
    SensorDir,
    PersistDir(&'static str),
    PersistFile(&'static str),
    Acdb,
    P4ac,
    Audiotype,
}

use Kind::*;

type Spec = (&'static str, &'static str, Kind);
const HEXAGON: Spec = ("hexagonrpcd_binary", "usr/bin/hexagonrpcd", Exec);
const SLPI_MDT: Spec = ("slpi_firmware_mdt", "usr/lib/firmware/slpi.mdt", File);
const SENSOR_SPECS: [(&str, Spec); 4] = [
    (
        "config",
        (
            "slpi_sensor_config",
            "usr/share/qcom/pico4/sensors/config",
            SensorDir,
        ),
    ),
    (
        "sns_reg.conf",
        (
            "slpi_sensor_sns_reg_conf",
            "usr/share/qcom/pico4/sensors/sns_reg.conf",
            File,
        ),
    ),
    (
        "registry",
        (
            "slpi_sensor_registry",
            "usr/share/qcom/pico4/sensors/registry",
            PersistDir("mnt/vendor/persist/sensors/registry/registry"),
        ),
    ),
    (
        "sns_reg_version",
        (
            "slpi_sensor_sns_reg_version",
            "usr/share/qcom/pico4/sensors/sns_reg_version",
            PersistFile("mnt/vendor/persist/sensors/registry/sns_reg_version"),
        ),
    ),
];
const SLPI_OPTIONAL: &[Spec] = &[
    ("slpi_firmware_b00", "usr/lib/firmware/slpi.b00", File),
    ("slpi_pd_map_slpir", "usr/lib/firmware/slpir.jsn", File),
    ("slpi_pd_map_slpius", "usr/lib/firmware/slpius.jsn", File),
    ("pico4_imu_cli", "usr/bin/pico4-imu", Exec),
];
const ADSP_REQUIRED: &[Spec] = &[
    HEXAGON,
    ("pico4_audiocal_binary", "usr/bin/pico4-audiocal", Exec),
    (
        "alsa_ucm2_pico4_conf",
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
        File,
    ),
    (
        "alsa_ucm2_pico4_hifi_conf",
        "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
        File,
    ),
    ("adsp_firmware_mdt", "usr/lib/firmware/adsp.mdt", File),
    (
        "audiopd_avs_config",
        "usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb",
        File,
    ),
    (
        "audiopd_dsp_libs",
        "usr/share/qcom/pico4-audio/dsp/adsp",
        FlatDir,
    ),
    ("pico4_acdb_database", "usr/lib/pico4-audio/acdb", Acdb),
];
const P4AC_ITEM: &str = "exported_audio_calibration_bin";
const ADSP_OPTIONAL: &[Spec] = &[
    ("adsp_firmware_b00", "usr/lib/firmware/adsp.b00", File),
    ("adsp_pd_map_adspr", "usr/lib/firmware/adspr.jsn", File),
    ("adsp_pd_map_adspua", "usr/lib/firmware/adspua.jsn", File),
    (
        "sami_audio_config",
        "usr/share/qcom/pico4-audio/dsp/adsp/sami_audio_config.json",
        File,
    ),
    (
        "persist_audiotype",
        "mnt/vendor/persist/picoconfig/audiotype",
        Audiotype,
    ),
    (
        P4AC_ITEM,
        "usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin",
        P4ac,
    ),
    ("samivolume_helper", "usr/libexec/pico4/samivolume", Exec),
    ("micmute_helper", "usr/libexec/pico4/micmute", Exec),
];

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Category {
    RequiredStatic,
    ConditionalInput,
    OperatingState,
}

#[derive(Serialize)]
struct Item {
    item_id: String,
    category: Category,
    logical_path: String,
    ok: bool,
    status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<usize>,
}

impl Item {
    fn new(
        id: impl Into<String>,
        category: Category,
        path: &str,
        status: Status,
        ok: bool,
    ) -> Self {
        Self {
            item_id: id.into(),
            category,
            logical_path: format!("/{path}"),
            ok,
            status,
            count: None,
        }
    }

    fn operating(id: impl Into<String>, path: &str, status: Status, ok: bool) -> Self {
        Self::new(id, Category::OperatingState, path, status, ok)
    }
}

struct Inspection {
    status: Status,
    ok: bool,
    count: Option<usize>,
    resource: Option<PathBuf>,
}

impl Inspection {
    fn status(status: Status) -> Self {
        Self {
            status,
            ok: status == "ok",
            count: None,
            resource: None,
        }
    }

    fn resource(node: Node) -> Self {
        Self {
            resource: Some(node.relative),
            ..Self::status("ok")
        }
    }

    fn item(&self, spec: Spec, category: Category) -> Item {
        Item {
            count: self.count,
            ..Item::new(spec.0, category, spec.1, self.status, self.ok)
        }
    }
}

fn flat(root: &Root, path: &Path, node: Node, limit: usize) -> Result<Inspection, Status> {
    let count = root
        .scan(path, limit)?
        .iter()
        .filter(|(_, n)| n.file(false).is_ok())
        .count();
    if count == 0 {
        return Err("empty_dir");
    }
    Ok(Inspection {
        count: Some(count),
        ..Inspection::resource(node)
    })
}

fn acdb(root: &Root, path: &Path) -> Result<Inspection, Status> {
    let (mut count, mut gcdb, mut avdb) = (0, false, false);
    for (name, node) in root.scan(path, SCAN_LIMIT)? {
        if !name.as_bytes().ends_with(b".acdb") {
            continue;
        }
        let Ok(header) = node.read(32, true) else {
            continue;
        };
        if header.len() != 32 || !header.starts_with(b"QCMSNDDB") {
            continue;
        }
        match &header[16..20] {
            b"GCDB" => gcdb = true,
            b"AVDB" => avdb = true,
            _ => continue,
        }
        count += 1;
    }
    let status = match (gcdb, avdb) {
        (false, false) => return Err("no_valid_acdb_files"),
        (false, true) => "missing_global_gcdb",
        (true, false) => "missing_device_avdb",
        (true, true) => "ok",
    };
    Ok(Inspection {
        count: Some(count),
        ..Inspection::status(status)
    })
}

fn valid_p4ac(raw: &[u8]) -> Option<()> {
    let u32_at = |offset| {
        Some(u32::from_le_bytes(
            raw.get(offset..offset + 4)?.try_into().ok()?,
        ))
    };
    let topology = u32_at(8)? as usize;
    if !raw.starts_with(b"P4AC")
        || u32_at(4)? != 2
        || topology == 0
        || u32_at(12)? != 2
        || topology > raw.len().checked_sub(16)?
    {
        return None;
    }
    let mut off = 16 + topology.next_multiple_of(4);
    let mut ports = 0;
    for _ in 0..2 {
        raw.get(off..off + 16)?;
        let bit = match &raw[off..off + 4] {
            [0x00, 0xB0, 1, 0] => 1,
            [0x37, 0xB0, 2, 0] => 2,
            _ => return None,
        };
        ports |= bit;
        let size = u32_at(off + 12)? as usize;
        off += 16;
        if size > raw.len() - off {
            return None;
        }
        off += size.next_multiple_of(4);
    }
    (off == raw.len() && ports == 3).then_some(())
}

fn inspect(root: &Root, (_, relative, kind): Spec) -> Inspection {
    fn read(root: &Root, path: &Path, kind: Kind) -> Result<Inspection, Status> {
        if matches!(kind, Audiotype) {
            let status = match root.text(path, 64).as_deref().map(str::trim) {
                Ok("S0") => "sami_s0_default_10002",
                Ok("S1") => "sami_s1_default_10002",
                Ok("S2") => "sami_s2_10003",
                Ok(_) => "other_default_10002",
                Err(&"blocked") => "blocked",
                Err(&"absent") => "absent_default_10002",
                Err(_) => "unreadable_default_10002",
            };
            return Ok(Inspection {
                ok: status.starts_with("sami_"),
                ..Inspection::status(status)
            });
        }
        let resolved = match root.resolve(path) {
            Err("dangling_symlink") if matches!(kind, P4ac) => {
                return Err("not_exported_dangling_link");
            }
            other => other?,
        };
        match kind {
            File | Exec => {
                resolved.file(matches!(kind, Exec))?;
                Ok(Inspection::resource(resolved))
            }
            FlatDir => flat(root, path, resolved, SCAN_LIMIT),
            SensorDir => flat(root, path, resolved, SENSOR_LIMIT),
            PersistDir(expected) | PersistFile(expected) => {
                let is_dir = matches!(kind, PersistDir(_));
                let expected_kind = if is_dir {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                };
                if resolved.kind != expected_kind {
                    return Err("wrong_kind");
                }
                match root.resolve(expected) {
                    Err("blocked") => return Err("blocked"),
                    Ok(node)
                        if node.kind == expected_kind && node.relative == resolved.relative => {}
                    _ => return Err("wrong_persist_target"),
                }
                if is_dir {
                    flat(root, path, resolved, SENSOR_LIMIT)
                } else {
                    resolved.file(false)?;
                    Ok(Inspection::resource(resolved))
                }
            }
            Acdb => acdb(root, path),
            P4ac => {
                if resolved.kind != FileType::RegularFile {
                    return Err("wrong_kind");
                }
                let raw = resolved
                    .read(1024 * 1024, false)
                    .map_err(|_| "invalid_p4ac_file")?;
                valid_p4ac(&raw).ok_or("invalid_p4ac_file")?;
                Ok(Inspection {
                    ok: true,
                    ..Inspection::status("exported_valid_p4ac_v2")
                })
            }
            Audiotype => unreachable!("handled before path resolution"),
        }
    }
    read(root, Path::new(relative), kind).unwrap_or_else(Inspection::status)
}

fn specs(root: &Root, category: Category, specs: &[Spec]) -> Vec<Item> {
    specs
        .iter()
        .map(|&spec| inspect(root, spec).item(spec, category))
        .collect()
}

#[derive(Clone, Copy)]
struct Board {
    status: Status,
    path: &'static str,
}

impl Board {
    fn inspect(root: &Root) -> Self {
        for path in [BOARD_PROC, BOARD_SYSFS] {
            let status = match root.resolve(path).and_then(|node| node.read(4096, false)) {
                Err("absent") => continue,
                Err(status) => status,
                Ok(raw) => {
                    let tokens = raw.split(|&b| b == 0).map(|token| token.trim_ascii());
                    let mut populated = false;
                    let mut phoenix = false;
                    let mut sm8250 = false;
                    for token in tokens {
                        populated |= !token.is_empty();
                        phoenix |= token == b"pico,phoenix";
                        sm8250 |= token == b"qcom,sm8250";
                    }
                    if phoenix && sm8250 {
                        BOARD_MATCH
                    } else if populated {
                        "unsupported_board"
                    } else {
                        "empty_file"
                    }
                }
            };
            return Self { status, path };
        }
        Self {
            status: "absent",
            path: BOARD_PROC,
        }
    }

    fn item(self) -> Item {
        Item::operating(
            "board_dt_compatible",
            self.path,
            self.status,
            self.status == BOARD_MATCH,
        )
    }
}

type SocFiles = [(&'static str, String); 7];

fn socinfo(root: &Root) -> Result<SocFiles, Status> {
    let reads = [
        "sys/kernel/debug/qcom_socinfo/hardware_platform",
        "sys/kernel/debug/qcom_socinfo/hardware_platform_subtype",
        "sys/kernel/debug/qcom_socinfo/platform_version",
        "sys/devices/soc0/soc_id",
        "sys/devices/soc0/revision",
    ]
    .map(|path| root.text(path, 64));
    for status in ["blocked", "unreadable", "oversized", "empty_file"] {
        if reads.iter().any(|r| r.as_ref().err() == Some(&status)) {
            return Err(status);
        }
    }
    let [
        Ok(platform),
        Ok(subtype),
        Ok(version),
        Ok(soc),
        Ok(revision),
    ] = reads.each_ref().map(|read| read.as_deref().map(str::trim))
    else {
        return Err("missing_inputs");
    };
    if (platform, subtype, soc) != ("8", "0", "356") {
        return Err("unsupported_hardware_values");
    }
    let decimal =
        |value: &str, max| value.len() <= max && value.bytes().all(|b| b.is_ascii_digit());
    let valid_revision = revision.split_once('.').is_some_and(|(major, minor)| {
        [major, minor]
            .iter()
            .all(|n| decimal(n, 5) && n.parse::<u16>().is_ok())
    });
    if !decimal(version, 10) || version.parse::<u32>().is_err() || !valid_revision {
        return Err("invalid_version_format");
    }
    Ok([
        ("hw_platform", "MTP"),
        ("platform_subtype", "Unknown"),
        ("platform_subtype_id", subtype),
        ("platform_version", version),
        ("machine", "KONA"),
        ("soc_id", soc),
        ("revision", revision),
    ]
    .map(|(name, value)| (name, format!("{value}\n"))))
}

fn recovery(value: Result<String, Status>) -> Status {
    match value.as_deref().map(str::trim) {
        Ok("enabled") => "enabled",
        Ok("disabled") => "disabled",
        Ok(_) => "other",
        Err(status) => status,
    }
}

fn remoteproc(root: &Root, target: &str) -> (Status, Status, &'static str) {
    let dir = match root.resolve(RPROC) {
        Ok(dir) if dir.kind == FileType::Directory => dir,
        Ok(_) => return ("wrong_kind", "absent", RECOVERY_SYSFS),
        Err(status) => return (status, "absent", RECOVERY_SYSFS),
    };
    let names = match dir.names(SCAN_LIMIT) {
        Ok(names) => names,
        Err(status) => return (status, status, RECOVERY_SYSFS),
    };
    for name in names {
        let path = Path::new(RPROC).join(&name);
        if !matches!(root.text(path.join("name"), 128), Ok(s) if s.trim() == target) {
            continue;
        }
        let state = match root.text(path.join("state"), 128).as_deref().map(str::trim) {
            Ok("running") => "running",
            Ok("offline") => "offline",
            Ok("suspended") => "suspended",
            Ok("crashed") => "crashed",
            Ok("deleted") => "deleted",
            Ok("attached") => "attached",
            Ok("detached") => "detached",
            Ok(_) => "other",
            Err(status) => status,
        };
        let recover = root.text(path.join("recovery"), 128);
        if matches!(recover, Err("absent" | "dangling_symlink" | "unreadable")) {
            let debug = root.text(
                Path::new("sys/kernel/debug/remoteproc")
                    .join(name)
                    .join("recovery"),
                128,
            );
            if debug != Err("absent")
                && !(recover == Err("unreadable") && debug == Err("unreadable"))
            {
                return (state, recovery(debug), RECOVERY_DEBUGFS);
            }
        }
        return (state, recovery(recover), RECOVERY_SYSFS);
    }
    ("absent", "absent", RECOVERY_SYSFS)
}

fn rpc_items(root: &Root, name: &str, device: &str) -> [Item; 3] {
    let (state, recovery, recovery_path) = remoteproc(root, name);
    let (node, present) = match root.resolve(device).map(|node| node.kind) {
        Ok(FileType::CharacterDevice) => ("present_char_device", true),
        Ok(FileType::RegularFile) if root.synthetic() => ("present_synthetic_placeholder", true),
        Ok(_) => ("wrong_kind", false),
        Err(status) => (status, false),
    };
    [
        Item::operating(
            format!("{name}_remoteproc_state"),
            "sys/class/remoteproc/*/state",
            state,
            state == "running",
        ),
        Item::operating(
            format!("{name}_remoteproc_recovery"),
            recovery_path.trim_start_matches('/'),
            recovery,
            recovery == "enabled",
        ),
        Item::operating(format!("{name}_fastrpc_node"), device, node, present),
    ]
}

fn device_dir(root: &Root, device: &Path) -> Result<Node, Status> {
    match root.resolve(device) {
        Ok(node) if node.kind == FileType::Directory => Ok(node),
        Ok(_) => Err("wrong_kind"),
        Err("absent") => Err("device_absent"),
        Err(status) => Err(status),
    }
}

fn binding(root: &Root, device: &str, driver_name: &str) -> Result<(), Status> {
    let device_path = Path::new(device);
    let dev = device_dir(root, device_path)?;
    if dev.relative.file_name() != device_path.file_name()
        || (!dev.relative.starts_with("sys/devices") && dev.relative != device_path)
    {
        return Err("wrong_device_target");
    }
    let link = match dev.child("driver") {
        Ok(node) => node,
        Err("absent") => return Err("unbound_reprobe_required"),
        Err(status) => return Err(status),
    };
    let target = link.link_target()?;
    let driver = match root.resolve(dev.relative.join("driver")) {
        Ok(node) => node,
        Err("absent" | "dangling_symlink") => return Err("unbound_reprobe_required"),
        Err(status) => return Err(status),
    };
    if driver.kind != FileType::Directory {
        return Err("wrong_kind");
    }
    let expected = Path::new(PLATFORM_DRIVERS).join(driver_name);
    if driver.relative != expected || target.file_name() != Some(OsStr::new(driver_name)) {
        return Err("wrong_driver");
    }
    Ok(())
}

fn is_alsa_card_dir_name(name: &OsStr) -> bool {
    let Some(suffix) = name.as_bytes().strip_prefix(b"card") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.iter().all(u8::is_ascii_digit)
        && (suffix.len() == 1 || suffix[0] != b'0')
}

fn alsa_card(root: &Root) -> Result<(), Status> {
    let card = root.resolve(ALSA_PICO4_CARD)?;
    if card.kind != FileType::Directory {
        return Err("wrong_kind");
    }
    if card.relative.parent() != Some(Path::new(ALSA_ASOUND_DIR))
        || !card.relative.file_name().is_some_and(is_alsa_card_dir_name)
    {
        return Err("wrong_card_target");
    }
    let id_node = match card.child("id") {
        Ok(node) => node,
        Err("absent") => return Err("missing_card_id"),
        Err(status) => return Err(status),
    };
    if id_node.kind == FileType::Symlink {
        return match root.resolve(card.relative.join("id")) {
            Err("blocked") => Err("blocked"),
            _ => Err("wrong_kind"),
        };
    }
    let raw = id_node.read(64, false)?;
    let text = String::from_utf8(raw).map_err(|_| "invalid_encoding")?;
    if text.strip_suffix('\n').unwrap_or(&text) != ALSA_PICO4_ID {
        return Err("wrong_card_id");
    }
    Ok(())
}

#[derive(Serialize)]
struct Section {
    static_requirements_met: bool,
    operating_state_active: bool,
    board_identity: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    sensors_root_preparable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    socinfo_status: Option<Status>,
    #[serde(skip_serializing_if = "Option::is_none")]
    calibration_export_ready: Option<bool>,
    required_static: Vec<Item>,
    conditional_inputs: Vec<Item>,
    operating_state: Vec<Item>,
}

fn sensor_resources(root: &Root) -> [(Item, Option<PathBuf>); 4] {
    SENSOR_SPECS.map(|(_, spec)| {
        let inspection = inspect(root, spec);
        (
            inspection.item(spec, Category::RequiredStatic),
            inspection.resource,
        )
    })
}

fn slpi(root: &Root, board: Board) -> Section {
    let resources = sensor_resources(root);
    let all_resources = resources.iter().all(|(_, path)| path.is_some());
    let mut required_static = specs(root, Category::RequiredStatic, &[HEXAGON, SLPI_MDT]);
    required_static.extend(resources.map(|(item, _)| item));
    let soc_status = socinfo(root).map_or_else(|status| status, |_| SOC_MATCH);
    let mut operating_state = vec![
        board.item(),
        Item::operating(
            "slpi_socinfo_inputs",
            "sys/kernel/debug/qcom_socinfo",
            soc_status,
            soc_status == SOC_MATCH,
        ),
    ];
    operating_state.extend(rpc_items(root, "slpi", "dev/fastrpc-sdsp"));
    Section {
        static_requirements_met: required_static.iter().all(|i| i.ok),
        operating_state_active: operating_state.iter().all(|i| i.ok),
        board_identity: board.status,
        sensors_root_preparable: Some(
            board.status == BOARD_MATCH && soc_status == SOC_MATCH && all_resources,
        ),
        socinfo_status: Some(soc_status),
        calibration_export_ready: None,
        required_static,
        conditional_inputs: specs(root, Category::ConditionalInput, SLPI_OPTIONAL),
        operating_state,
    }
}

fn adsp(root: &Root, board: Board) -> Section {
    let required_static = specs(root, Category::RequiredStatic, ADSP_REQUIRED);
    let conditional_inputs = specs(root, Category::ConditionalInput, ADSP_OPTIONAL);
    let exported = conditional_inputs
        .iter()
        .any(|i| i.item_id == P4AC_ITEM && i.ok);
    let va = binding(root, VA_MACRO_DEVICE, VA_MACRO_DRIVER);
    let calibration = binding(root, Q6_CAL_DEVICE, Q6_CAL_DRIVER);
    let card = alsa_card(root);
    let mut operating_state = vec![board.item()];
    operating_state.extend(rpc_items(root, "adsp", "dev/fastrpc-adsp"));
    operating_state.extend([
        Item::operating(
            "lpass_va_macro_binding",
            VA_MACRO_DEVICE,
            va.err().unwrap_or("bound"),
            va.is_ok(),
        ),
        Item::operating(
            "q6calibration_binding",
            Q6_CAL_DEVICE,
            calibration.err().unwrap_or("bound"),
            calibration.is_ok(),
        ),
        Item::operating(
            "alsa_pico4_card",
            ALSA_PICO4_CARD,
            card.err().unwrap_or("present"),
            card.is_ok(),
        ),
    ]);
    Section {
        static_requirements_met: required_static.iter().all(|i| i.ok),
        operating_state_active: exported && operating_state.iter().all(|i| i.ok),
        board_identity: board.status,
        sensors_root_preparable: None,
        socinfo_status: None,
        calibration_export_ready: Some(exported),
        required_static,
        conditional_inputs,
        operating_state,
    }
}

#[derive(Default, Serialize)]
struct Honesty {
    hardware_verified: bool,
    dsp_boot_performed: bool,
    sysfs_writes_performed: bool,
    services_activated: bool,
    live_imu_or_audio_verified: bool,
}

#[derive(Serialize)]
pub struct CheckReport {
    schema_version: u8,
    mode: &'static str,
    subsystem: Subsystem,
    confined_synthetic_root: bool,
    board_identity: Status,
    pub static_requirements_met: bool,
    sensors_root_preparable: bool,
    operating_state_signals_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    slpi_sensors: Option<Section>,
    #[serde(skip_serializing_if = "Option::is_none")]
    adsp_audio: Option<Section>,
    #[serde(flatten)]
    honesty: Honesty,
    honesty_note: &'static str,
}

fn python_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

impl CheckReport {
    pub fn inspect(root: &Root, subsystem: Subsystem) -> Self {
        let board = Board::inspect(root);
        let slpi_sensors = (!matches!(subsystem, Subsystem::Adsp)).then(|| slpi(root, board));
        let adsp_audio = (!matches!(subsystem, Subsystem::Slpi)).then(|| adsp(root, board));
        let sections = slpi_sensors.iter().chain(adsp_audio.iter());
        let static_requirements_met = sections.clone().all(|s| s.static_requirements_met)
            && !matches!(board.status, "unsupported_board" | "blocked");
        let operating_state_signals_active =
            board.status == BOARD_MATCH && sections.clone().all(|s| s.operating_state_active);
        Self {
            schema_version: 1,
            mode: "read_only_check",
            subsystem,
            confined_synthetic_root: root.synthetic(),
            board_identity: board.status,
            static_requirements_met,
            operating_state_signals_active,
            sensors_root_preparable: slpi_sensors
                .as_ref()
                .and_then(|s| s.sensors_root_preparable)
                .unwrap_or(false),
            slpi_sensors,
            adsp_audio,
            honesty: Honesty::default(),
            honesty_note: CHECK_NOTE,
        }
    }

    pub fn print_text(&self) {
        println!(
            "PICO 4 DSP Runtime Check (subsystem={}, synthetic_root={})",
            self.subsystem.label(),
            python_bool(self.confined_synthetic_root)
        );
        println!(
            "  board={} static_ok={} preparable={} operating_active={} hardware_verified=False",
            self.board_identity,
            python_bool(self.static_requirements_met),
            python_bool(self.sensors_root_preparable),
            python_bool(self.operating_state_signals_active)
        );
        for (label, section) in [
            ("SLPI/Sensors", &self.slpi_sensors),
            ("ADSP/Audio", &self.adsp_audio),
        ] {
            let Some(section) = section else {
                continue;
            };
            println!("[{label}]");
            for (bucket, items) in [
                ("required_static", &section.required_static),
                ("conditional_inputs", &section.conditional_inputs),
                ("operating_state", &section.operating_state),
            ] {
                for item in items {
                    let check = if item.ok { "OK" } else { "NO" };
                    let count = item
                        .count
                        .map_or_else(String::new, |n| format!(" count={n}"));
                    println!(
                        "  [{bucket}] {check} {}: {} ({}{count})",
                        item.item_id, item.status, item.logical_path
                    );
                }
            }
        }
        println!("Note: {CHECK_NOTE}");
    }
}

#[derive(Serialize)]
pub struct PrepareReport {
    schema_version: u8,
    mode: &'static str,
    prepared: bool,
    confined_synthetic_root: bool,
    board_identity: Status,
    socinfo_status: Status,
    output_mode: &'static str,
    link_mode: &'static str,
    socinfo_files_written: Vec<String>,
    sensor_links_created: Vec<String>,
    vendor_data_copied: bool,
    #[serde(flatten)]
    honesty: Honesty,
    honesty_note: &'static str,
}

pub fn require_phoenix(root: &Root) -> Result<(), String> {
    let board = Board::inspect(root);
    if board.status != BOARD_MATCH {
        return Err(format!(
            "Refusing prepare: board identity is {} (requires pico,phoenix).",
            board.status
        ));
    }
    Ok(())
}

impl PrepareReport {
    pub fn prepare(root: &Root, output: &Path) -> Result<Self, String> {
        require_phoenix(root)?;
        let values = socinfo(root).map_err(|s| {
            format!("Refusing prepare: socinfo status is {s} (never synthesizes unknown values).")
        })?;
        let resources = sensor_resources(root);
        let missing: Vec<_> = resources
            .iter()
            .filter(|(item, _)| !item.ok)
            .map(|(i, _)| i.item_id.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "Refusing prepare: incomplete SLPI sensor resources ({}).",
                missing.join(", ")
            ));
        }
        let sources: Vec<_> = SENSOR_SPECS
            .iter()
            .zip(&resources)
            .filter_map(|((name, _), (_, path))| path.as_deref().map(|path| (*name, path)))
            .collect();
        let qcom = root
            .resolve(PICO4_DIR)
            .ok()
            .filter(|node| node.kind == FileType::Directory);
        let sensor_dir = root
            .resolve(SENSOR_DIR)
            .ok()
            .filter(|node| node.kind == FileType::Directory);
        let mut protected: Vec<_> = sources.iter().map(|(_, path)| *path).collect();
        protected.extend(
            [qcom.as_ref(), sensor_dir.as_ref()]
                .into_iter()
                .flatten()
                .map(|n| n.relative.as_path()),
        );
        let output = root.output_path(output, &protected)?;
        let links: Vec<_> = sources
            .iter()
            .map(|(name, path)| (*name, root.link_target(&output, path)))
            .collect();
        root.write_output(&output, &values, &links)?;
        Ok(Self {
            schema_version: 1,
            mode: "prepare_sensors_root",
            prepared: true,
            confined_synthetic_root: root.synthetic(),
            board_identity: BOARD_MATCH,
            socinfo_status: SOC_MATCH,
            output_mode: "0700",
            link_mode: if root.synthetic() {
                "relative_in_root"
            } else {
                "canonical_in_root"
            },
            socinfo_files_written: values
                .iter()
                .map(|(name, _)| format!("socinfo/{name}"))
                .collect(),
            sensor_links_created: links
                .iter()
                .map(|(name, _)| format!("sensors/{name}"))
                .collect(),
            vendor_data_copied: false,
            honesty: Honesty::default(),
            honesty_note: PREPARE_NOTE,
        })
    }

    pub fn print_text(&self) {
        println!(
            "Prepared SLPI sensors root (mode={}, link_mode={}, socinfo={}, links={}, vendor_data_copied=False, hardware_verified=False)",
            self.output_mode,
            self.link_mode,
            self.socinfo_files_written.len(),
            self.sensor_links_created.len()
        );
        println!("Note: {PREPARE_NOTE}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{CWD, Mode, mknodat};
    use std::fs;
    use std::os::unix::fs::symlink;

    fn mkfifo(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    }

    fn seed_binding(root: &Path, sys_dev_rel: &str, bus_dev: &str, driver: &str, up: &str) {
        fs::create_dir_all(root.join(PLATFORM_DRIVERS).join(driver)).unwrap();
        fs::create_dir_all(root.join("sys/bus/platform/devices")).unwrap();
        fs::create_dir_all(root.join(sys_dev_rel)).unwrap();
        symlink(
            format!("{up}bus/platform/drivers/{driver}"),
            root.join(sys_dev_rel).join("driver"),
        )
        .unwrap();
        let target = format!(
            "../../../{}",
            sys_dev_rel.strip_prefix("sys/").unwrap_or(sys_dev_rel)
        );
        symlink(target, root.join("sys/bus/platform/devices").join(bus_dev)).unwrap();
    }

    #[test]
    fn platform_bindings_require_exact_device_and_driver_directories() {
        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path();
        let cal_dev = "17300000.remoteproc:glink-edge:apr:service@8:calibration";
        let cal_sys = format!(
            "sys/devices/platform/soc@0/17300000.remoteproc/17300000.remoteproc:glink-edge/17300000.remoteproc:glink-edge.apr.-1.-1/17300000.remoteproc:glink-edge:apr:service@8/{cal_dev}"
        );
        seed_binding(
            fixture,
            "sys/devices/platform/soc@0/3370000.codec",
            "3370000.codec",
            VA_MACRO_DRIVER,
            "../../../../",
        );
        seed_binding(
            fixture,
            &cal_sys,
            cal_dev,
            Q6_CAL_DRIVER,
            "../../../../../../../../",
        );
        let root = Root::open(fixture).unwrap();
        assert_eq!(binding(&root, VA_MACRO_DEVICE, VA_MACRO_DRIVER), Ok(()));
        assert_eq!(binding(&root, Q6_CAL_DEVICE, Q6_CAL_DRIVER), Ok(()));

        // Unproved alias (q6calibration-pico4) and symlinked alias indirection must fail.
        let cal_driver_link = fixture.join(&cal_sys).join("driver");
        fs::remove_file(&cal_driver_link).unwrap();
        fs::create_dir_all(fixture.join(PLATFORM_DRIVERS).join("q6calibration-pico4")).unwrap();
        symlink(
            "../../../../../../../../bus/platform/drivers/q6calibration-pico4",
            &cal_driver_link,
        )
        .unwrap();
        assert_eq!(
            binding(&root, Q6_CAL_DEVICE, Q6_CAL_DRIVER),
            Err("wrong_driver")
        );
        fs::remove_dir(fixture.join(PLATFORM_DRIVERS).join("q6calibration-pico4")).unwrap();
        symlink(
            Q6_CAL_DRIVER,
            fixture.join(PLATFORM_DRIVERS).join("q6calibration-pico4"),
        )
        .unwrap();
        assert_eq!(
            binding(&root, Q6_CAL_DEVICE, Q6_CAL_DRIVER),
            Err("wrong_driver")
        );

        // Fake dir, fake regular file, FIFO placeholder, unbound, and escape all fail closed.
        let va_driver_link = fixture.join("sys/devices/platform/soc@0/3370000.codec/driver");
        fs::remove_file(&va_driver_link).unwrap();
        assert_eq!(
            binding(&root, VA_MACRO_DEVICE, VA_MACRO_DRIVER),
            Err("unbound_reprobe_required")
        );
        fs::create_dir(&va_driver_link).unwrap();
        assert_eq!(
            binding(&root, VA_MACRO_DEVICE, VA_MACRO_DRIVER),
            Err("wrong_kind")
        );
        fs::remove_dir(&va_driver_link).unwrap();
        mkfifo(&va_driver_link);
        assert_eq!(
            binding(&root, VA_MACRO_DEVICE, VA_MACRO_DRIVER),
            Err("wrong_kind")
        );
        fs::remove_file(&va_driver_link).unwrap();
        symlink("../../../../../../../../outside", &va_driver_link).unwrap();
        assert_eq!(
            binding(&root, VA_MACRO_DEVICE, VA_MACRO_DRIVER),
            Err("blocked")
        );
    }

    #[test]
    fn alsa_card_requires_card_dir_with_regular_matching_id_without_blocking() {
        let temp = tempfile::tempdir().unwrap();
        let fixture = temp.path();
        fs::create_dir_all(fixture.join("proc/asound/card0")).unwrap();
        fs::write(fixture.join("proc/asound/card0/id"), b"PICO4\n").unwrap();
        symlink("card0", fixture.join("proc/asound/PICO4")).unwrap();
        let root = Root::open(fixture).unwrap();
        assert_eq!(alsa_card(&root), Ok(()));

        // Non-zero card index works too; leading zeros are rejected.
        fs::remove_file(fixture.join("proc/asound/PICO4")).unwrap();
        fs::create_dir_all(fixture.join("proc/asound/card12")).unwrap();
        fs::write(fixture.join("proc/asound/card12/id"), b"PICO4\n").unwrap();
        symlink("card12", fixture.join("proc/asound/PICO4")).unwrap();
        assert_eq!(alsa_card(&root), Ok(()));

        // Wrong ID, missing ID, symlinked ID, and FIFO ID all fail without blocking.
        fs::write(fixture.join("proc/asound/card12/id"), b"Dummy\n").unwrap();
        assert_eq!(alsa_card(&root), Err("wrong_card_id"));
        fs::remove_file(fixture.join("proc/asound/card12/id")).unwrap();
        assert_eq!(alsa_card(&root), Err("missing_card_id"));
        mkfifo(&fixture.join("proc/asound/card12/id"));
        assert_eq!(alsa_card(&root), Err("wrong_kind"));
        fs::remove_file(fixture.join("proc/asound/card12/id")).unwrap();
        symlink(
            "../../../../../../outside",
            fixture.join("proc/asound/card12/id"),
        )
        .unwrap();
        assert_eq!(alsa_card(&root), Err("blocked"));

        // Bare directory proc/asound/PICO4 (even with id) and FIFO at PICO4 fail closed.
        fs::remove_file(fixture.join("proc/asound/PICO4")).unwrap();
        fs::create_dir_all(fixture.join("proc/asound/PICO4")).unwrap();
        fs::write(fixture.join("proc/asound/PICO4/id"), b"PICO4\n").unwrap();
        assert_eq!(alsa_card(&root), Err("wrong_card_target"));
        fs::remove_dir_all(fixture.join("proc/asound/PICO4")).unwrap();
        mkfifo(&fixture.join("proc/asound/PICO4"));
        assert_eq!(alsa_card(&root), Err("wrong_kind"));
    }
}

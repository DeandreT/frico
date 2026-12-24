// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Read-only runtime-file, display, and tracking prerequisite checks.

use rustix::fs::{Access, FileType};
use serde_json::{Map, Value};

use super::board::{outcome, val};
use super::root::{Entry, Links, Root, normalize, numbered, quote};
use super::{BASALT, CALIBRATION, Check, Environment, FAN, GUARD, OPENXR, TURNIP, VIO, WRAPPER};
use super::{drm, firmware};

const ACTIVE: &str = "/etc/openxr/1/active_runtime.json";
const MONADO: &str = "/usr/bin/monado-service";
const RW: Access = Access::READ_OK.union(Access::WRITE_OK);
const RX: Access = Access::READ_OK.union(Access::EXEC_OK);

fn json(entry: &Entry, limit: usize, label: &str) -> Result<Value, String> {
    let raw = entry
        .read(limit, false)
        .map_err(|err| format!("cannot read {label} ({err})"))?;
    serde_json::from_slice(&raw).map_err(|err| format!("invalid JSON in {label}: {err}"))
}

fn library_path(doc: &str, value: &str) -> String {
    if value.starts_with('/') {
        value.to_owned()
    } else if !value.contains('/') {
        format!("/usr/lib/{value}")
    } else {
        let parent = doc.rsplit_once('/').map_or("", |(dir, _)| dir);
        format!("{parent}/{value}")
    }
}

fn elf(entry: &Entry) -> Result<(), String> {
    let path = &entry.canonical;
    if !entry.accessible(Access::READ_OK) {
        return Err(format!("{path} is not readable"));
    }
    let header = entry
        .read(24, true)
        .map_err(|err| format!("{path} cannot be opened as a regular file ({err})"))?;
    if header.len() < 20 || &header[..4] != b"\x7fELF" {
        return Err(format!("{path} is not an ELF shared object"));
    }
    let (class, data) = (header[4], header[5]);
    let kind = u16::from_le_bytes([header[16], header[17]]);
    let machine = u16::from_le_bytes([header[18], header[19]]);
    if (class, data, kind, machine) != (2, 1, 3, 183) {
        return Err(format!(
            "{path} expected ELF64 LE ET_DYN EM_AARCH64 (2/1/3/183), got ({class}/{data}/{kind}/{machine})"
        ));
    }
    Ok(())
}

fn library_matches(entry: &Entry, soname: &str) -> bool {
    let path = &entry.canonical;
    let base = path.rsplit('/').next().unwrap_or_default();
    (path.starts_with("/usr/lib/") || path.starts_with("/lib/"))
        && (base == soname
            || base
                .strip_prefix(soname)
                .is_some_and(|suffix| suffix.starts_with('.')))
}

fn openxr(root: &Root, errors: &mut Vec<String>) -> Result<(), String> {
    let entry = root.lookup(ACTIVE, Links::Resolve).map_err(|err| {
        format!(
            "active OpenXR link {ACTIVE} invalid or dangling ({})",
            err.1
        )
    })?;
    if entry.canonical != OPENXR {
        return Err(format!(
            "active OpenXR link {ACTIVE} resolves to {}, expected {}",
            quote(&entry.canonical),
            quote(OPENXR)
        ));
    }
    let doc = json(&entry, 262144, OPENXR)?;
    if doc["file_format_version"].as_str() != Some("1.0.0") {
        errors.push(format!("{OPENXR}: expected file_format_version '1.0.0'"));
    }
    let path = path_value(&doc["runtime"]["library_path"])
        .ok_or_else(|| format!("{OPENXR}: missing runtime.library_path"))?;
    let lib = root
        .lookup(&library_path(OPENXR, path), Links::Resolve)
        .map_err(|err| {
            format!(
                "{OPENXR} library_path {} unresolvable ({})",
                quote(path),
                err.1
            )
        })?;
    if !library_matches(&lib, "libopenxr_monado.so") {
        return Err(format!(
            "{OPENXR} library_path resolves to {}, expected /usr/lib/libopenxr_monado.so*",
            quote(&lib.canonical)
        ));
    }
    elf(&lib)
}

fn path_value(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| !s.trim().is_empty())
}

fn turnip(root: &Root, errors: &mut Vec<String>) -> Result<(), String> {
    let entry = root
        .lookup(TURNIP, Links::Resolve)
        .map_err(|err| format!("missing pinned Turnip ICD {TURNIP} ({})", err.1))?;
    let doc = json(&entry, 65536, TURNIP)?;
    if !doc.is_object() {
        return Err(format!("{TURNIP}: root JSON must be an object"));
    }
    let ffv = &doc["file_format_version"];
    if !ffv.as_str().is_some_and(|s| s.starts_with("1.0.")) {
        errors.push(format!(
            "{TURNIP}: expected file_format_version '1.0.x', got {ffv}"
        ));
    }
    let icd: &Map<String, Value> = doc["ICD"]
        .as_object()
        .ok_or_else(|| format!("{TURNIP}: missing 'ICD' object"))?;
    if let Some(arch) = icd.get("library_arch")
        && !arch.is_null()
        && arch.as_str() != Some("64")
        && arch.as_i64() != Some(64)
    {
        errors.push(format!("{TURNIP}: expected library_arch '64', got {arch}"));
    }
    let path = icd
        .get("library_path")
        .and_then(path_value)
        .ok_or_else(|| format!("{TURNIP}: missing ICD.library_path"))?;
    let lib = root
        .lookup(&library_path(TURNIP, path), Links::Resolve)
        .map_err(|err| {
            format!(
                "{TURNIP} ICD.library_path {} unresolvable ({})",
                quote(path),
                err.1
            )
        })?;
    if !library_matches(&lib, "libvulkan_freedreno.so") {
        return Err(format!(
            "{TURNIP} points to {}, expected /usr/lib/libvulkan_freedreno.so*",
            quote(&lib.canonical)
        ));
    }
    elf(&lib)
}

fn basalt(root: &Root) -> Result<(), String> {
    let entry = root
        .lookup(BASALT, Links::Resolve)
        .map_err(|err| format!("missing or unresolvable {BASALT} ({})", err.1))?;
    if !library_matches(&entry, "libbasalt.so") {
        return Err(format!(
            "{BASALT} resolves to unexpected path {}",
            quote(&entry.canonical)
        ));
    }
    elf(&entry)
}

fn vio(root: &Root) -> Result<(), String> {
    let entry = root
        .lookup(VIO, Links::Resolve)
        .map_err(|err| format!("missing {VIO} ({})", err.1))?;
    if json(&entry, 262144, VIO)?.is_object() {
        Ok(())
    } else {
        Err(format!("{VIO}: root JSON must be an object"))
    }
}

pub(super) fn runtime(root: &Root) -> Check {
    let mut errors = Vec::new();
    for path in [WRAPPER, MONADO] {
        if !root
            .lookup(path, Links::Resolve)
            .is_ok_and(|entry| entry.kind() == FileType::RegularFile && entry.accessible(RX))
        {
            errors.push(format!("missing or non-executable {path}"));
        }
    }
    if let Err(err) = openxr(root, &mut errors) {
        errors.push(err);
    }
    errors.extend(
        [basalt(root), vio(root)]
            .into_iter()
            .filter_map(Result::err),
    );
    if let Err(err) = turnip(root, &mut errors) {
        errors.push(err);
    }
    for path in [FAN, GUARD] {
        match root.lookup(path, Links::Reject) {
            Err(err) => errors.push(format!("missing or invalid {path} ({})", err.1)),
            Ok(entry) if entry.kind() != FileType::RegularFile => {
                errors.push(format!("{path} is not a regular file"))
            }
            Ok(entry) if !entry.accessible(RX) => {
                errors.push(format!("{path} is not readable/executable"))
            }
            Ok(_) => {}
        }
    }
    Check::new(
        "runtime_files",
        outcome(errors, || {
            "Monado wrapper, active OpenXR link -> Monado, AArch64 libbasalt.so + pico4-vio.json, pinned Turnip ICD -> AArch64 libvulkan_freedreno.so, and pico4-power helpers present (file/ELF checks only; does not prove runtime rendering).".to_owned()
        }),
        "Assemble an ARM64 rootfs with Mesa Turnip (/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json + AArch64 libvulkan_freedreno.so) plus Frico's pico4-monado, pico4-basalt, pico4-session, and pico4-power overlay.",
    )
}

pub(super) fn slpi(root: &Root) -> Check {
    let class = "/sys/class/remoteproc";
    let state = root
        .names(class)
        .unwrap_or_default()
        .into_iter()
        .find_map(|name| {
            let dir = format!("{class}/{name}");
            (root.text(&format!("{dir}/name"), 128, true)?.trim() == "slpi").then(|| {
                root.text(&format!("{dir}/state"), 128, true)
                    .filter(|text| !text.is_empty())
                    .map_or_else(|| "unknown".to_owned(), |s| s.trim().to_owned())
            })
        });
    let mut errors = Vec::new();
    if !root
        .lookup("/usr/lib/firmware/slpi.mdt", Links::Resolve)
        .is_ok_and(|entry| {
            entry.kind() == FileType::RegularFile && entry.accessible(Access::READ_OK)
        })
    {
        errors.push("missing owner-supplied /usr/lib/firmware/slpi.mdt".to_owned());
    }
    if state.as_deref() != Some("running") {
        errors.push(format!(
            "SLPI remoteproc state is {} (expected 'running')",
            state.as_deref().map_or("None".to_owned(), quote)
        ));
    }
    Check::new(
        "slpi_sensor_dsp",
        outcome(errors, || {
            "SLPI firmware present and remoteproc slpi reports 'running' (prerequisite check only; operator-run hexagonrpcd readiness and live QRTR IMU streaming are unverified, and upstream Monado can still fall back to simulated_prober on runtime probe failure).".to_owned()
        }),
        "Outside this unprivileged session, supply SLPI firmware and start SLPI remoteproc + hexagonrpcd (sensorspd) before launching.",
    )
}

fn device_count(root: &Root, dir: &str, prefix: &str) -> usize {
    root.names(dir)
        .unwrap_or_default()
        .iter()
        .filter(|name| numbered(name, prefix) && root.accessible(&format!("{dir}/{name}"), RW))
        .count()
}

pub(super) fn gpu(root: &Root) -> Check {
    let mut errors = Vec::new();
    let layout = firmware::adreno(root, &mut errors);
    let display = drm::inspect(root).unwrap_or_else(|error| {
        errors.push(error);
        String::new()
    });
    Check::new(
        "gpu_and_panel",
        outcome(errors, || {
            format!(
                "Adreno 650 firmware presence (zap={}, ucode={}; contents, split segments, and signatures unverified). {display}",
                firmware::ZAP,
                layout.unwrap_or_default()
            )
        }),
        "Outside this session, supply the required Adreno 650 firmware, use combined Phoenix DRM, grant ordinary-user access to its DPU primary and render nodes, and ensure the bonded panel is bound and advertises 4320x2160.",
    )
}

pub(super) fn tracking(root: &Root, env: &Environment) -> (Check, Option<String>) {
    let configured = val(env, "PICO4_CALIBRATION_DIR").trim();
    let raw = if configured.is_empty() {
        CALIBRATION
    } else {
        configured
    };
    let calib = normalize(raw);
    let mut errors = Vec::new();
    if let Some(dir) = &calib {
        let dir = dir.trim_end_matches('/');
        let missing: Vec<_> = (0..4)
            .map(|i| format!("cam{i}/sensor.yaml"))
            .filter(|rel| !root.accessible(&format!("{dir}/pvr/mav0/{rel}"), Access::READ_OK))
            .collect();
        if !missing.is_empty() {
            errors.push(format!(
                "missing readable camera calibration under {dir}/pvr/mav0 ({})",
                missing.join(", ")
            ));
        }
    } else {
        errors.push(format!("invalid PICO4_CALIBRATION_DIR {}", quote(raw)));
    }
    for (path, desc) in [
        ("/dev/spidev0.0", "nRF52832 station / camera sync"),
        ("/dev/ttyHS1", "GD32 IPD/backlight MCU"),
    ] {
        if !root.accessible(path, RW) {
            errors.push(format!("missing or inaccessible {path} ({desc})"));
        }
    }
    let videos = device_count(root, "/dev", "video");
    let media = device_count(root, "/dev", "media");
    if videos < 4 {
        errors.push(format!(
            "need >=4 readable/writable /dev/video* tracking camera nodes (found {videos})"
        ));
    }
    if media == 0 {
        errors.push("need >=1 readable/writable /dev/media* CAMSS graph node (found 0)".to_owned());
    }
    let result = outcome(errors, || {
        format!(
            "Basalt 4-camera calibration ({}), spidev0.0, ttyHS1, {videos} video nodes, and {media} media node(s) accessible (prerequisite check only; does not prove 6DoF tracking).",
            calib.as_deref().unwrap_or_default()
        )
    });
    (
        Check::new(
            "basalt_6dof_hardware",
            result,
            "Outside this session, mount/link read-only factory /mnt/vendor/persist/pvr calibration and grant ordinary-user device access to spidev0.0, ttyHS1, video*, and media*.",
        ),
        calib,
    )
}

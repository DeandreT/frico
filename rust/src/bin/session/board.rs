// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Operator, board, environment, and exclusive-session guards.

use rustix::fs::{Access, FileType};

use super::root::{Entry, Links, Root, normalize, quote};
use super::{BASALT, Check, Environment, OPENXR, Observations, TURNIP, VIO};

pub(super) fn guards(root: &Root, env: &Environment, obs: &Observations<'_>) -> Vec<Check> {
    let uid = obs.uid;
    let user = if uid == 0 {
        Err("Refusing to run standalone user session as root (euid=0).".to_owned())
    } else {
        Ok(format!("Running as unprivileged user (euid={uid})."))
    };
    let arch = if obs.machine == "aarch64" {
        Ok("Native aarch64 architecture verified.".to_owned())
    } else {
        Err(format!(
            "Unsupported CPU architecture {}; requires native 'aarch64'.",
            quote(obs.machine)
        ))
    };
    let (runtime_check, runtime_dir) = runtime_dir(root, val(env, "XDG_RUNTIME_DIR"), uid);
    vec![
        Check::new(
            "ordinary_user",
            user,
            "Run as an ordinary unprivileged user with operator-provisioned XR device access.",
        ),
        Check::new(
            "architecture",
            arch,
            "Run only on a native ARM64 PICO 4 Linux guest.",
        ),
        Check::new(
            "environment_policy",
            environment(env),
            "Unset simulated/qwerty/non-Basalt/arbitrary Vulkan ICD overrides before launching.",
        ),
        Check::new(
            "board_identity",
            board(root),
            "Boot native mainline/phoenix with sm8250-pico4-phoenix.dtb; launch is refused on non-PICO-4, downstream Android 4.19, QEMU or a VM.",
        ),
        Check::new(
            "runtime_dir",
            runtime_check,
            "Use a private, real, non-symlink XDG_RUNTIME_DIR owned by the invoking user with exact mode 0700.",
        ),
        Check::new(
            "exclusive_runtime",
            exclusive(root, runtime_dir.as_deref(), obs.pid),
            "Stop SteamVR or any existing Monado instance before starting standalone Monado.",
        ),
    ]
}

pub(super) fn val<'a>(env: &'a Environment, name: &str) -> &'a str {
    env.get(name).map_or("", String::as_str)
}

fn environment(env: &Environment) -> Result<String, String> {
    let mut errors = Vec::new();
    let falsy = ["0", "false", "no", "off"];
    for name in [
        "SIMULATED_ENABLE",
        "SIMULATED_ROTATE",
        "QWERTY_ENABLE",
        "QWERTY_COMBINE",
    ] {
        let value = val(env, name);
        if !value.trim().is_empty() && !falsy.contains(&value.trim().to_ascii_lowercase().as_str())
        {
            errors.push(format!(
                "{name}={} requests simulated/qwerty driver",
                quote(value)
            ));
        }
    }
    if falsy.contains(&val(env, "PICO4_SLAM").trim().to_ascii_lowercase().as_str()) {
        errors.push(format!(
            "PICO4_SLAM={} disables 6DoF SLAM",
            quote(val(env, "PICO4_SLAM"))
        ));
    }
    let backend = val(env, "PICO4_SLAM_BACKEND").trim();
    if !matches!(backend, "" | "basalt") {
        errors.push(format!(
            "PICO4_SLAM_BACKEND={} is not allowed (standalone session requires 'basalt')",
            quote(backend)
        ));
    }
    for name in ["VK_DRIVER_FILES", "VK_ICD_FILENAMES"] {
        let value = val(env, name).trim();
        if !value.is_empty() && value != TURNIP {
            errors.push(format!(
                "{name}={} overrides pinned Turnip ICD ({TURNIP})",
                quote(value)
            ));
        }
    }
    for name in [
        "VK_ADD_DRIVER_FILES",
        "VK_LOADER_DRIVERS_SELECT",
        "VK_LOADER_DRIVERS_DISABLE",
    ] {
        let value = val(env, name).trim();
        if !value.is_empty() {
            errors.push(format!(
                "{name}={} is disallowed (standalone session pins Turnip ICD only)",
                quote(value)
            ));
        }
    }
    for (name, expected) in [
        ("XR_RUNTIME_JSON", OPENXR),
        ("VIT_SYSTEM_LIBRARY_PATH", BASALT),
        ("PICO4_SLAM_VIO_CONFIG", VIO),
    ] {
        let value = val(env, name).trim();
        if !value.is_empty() && value != expected {
            errors.push(format!(
                "{name}={} overrides pinned path ({expected})",
                quote(value)
            ));
        }
    }
    outcome(errors, || {
        "No simulated, non-Basalt, or non-Turnip environment overrides set.".to_owned()
    })
}

fn board(root: &Root) -> Result<String, String> {
    const REQUIRED: [&str; 2] = ["pico,phoenix", "qcom,sm8250"];
    const FORBIDDEN: [&str; 8] = [
        "qemu",
        "virt",
        "dummy-virt",
        "sm8650",
        "deckard",
        "kona-mtp",
        "goldfish",
        "ranchu",
    ];
    const VM: [&str; 8] = [
        "qemu",
        "kvm",
        "bochs",
        "vmware",
        "virtualbox",
        "hypervisor",
        "bhyve",
        "xen",
    ];
    let compatible = root.text("/proc/device-tree/compatible", 4096, true).filter(|text| !text.is_empty())
        .ok_or_else(|| "Cannot read Device Tree compatible at /proc/device-tree/compatible; refusing ambiguous host/board.".to_owned())?;
    let tokens: Vec<_> = compatible
        .split('\0')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .collect();
    let missing: Vec<_> = REQUIRED
        .into_iter()
        .filter(|token| !tokens.contains(token))
        .collect();
    let forbidden: Vec<_> = tokens
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .filter(|token| FORBIDDEN.iter().any(|bad| token.contains(bad)))
        .collect();
    let mut markers = Vec::new();
    for path in [
        "/proc/device-tree/model",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/product_name",
        "/proc/cpuinfo",
    ] {
        if let Some(text) = root.text(path, 32768, true) {
            let low = text.to_ascii_lowercase();
            markers.extend(
                VM.into_iter()
                    .filter(|marker| low.contains(marker))
                    .map(|m| format!("{}:{m}", &path[1..])),
            );
        }
    }
    let mut errors = Vec::new();
    if !missing.is_empty() {
        errors.push(format!(
            "missing required DT compatible {missing:?} (found {tokens:?})"
        ));
    }
    if !forbidden.is_empty() {
        errors.push(format!("forbidden/ambiguous DT compatible {forbidden:?}"));
    }
    if !markers.is_empty() {
        errors.push(format!(
            "virtualized/QEMU marker detected ({})",
            markers.join(", ")
        ));
    }
    outcome(errors, || {
        format!(
            "Verified PICO 4 SM8250 DT compatible ({}).",
            tokens.join(", ")
        )
    })
}

fn runtime_dir(root: &Root, raw: &str, uid: u32) -> (Result<String, String>, Option<String>) {
    let raw = raw.trim();
    let verify = || -> Result<Entry, String> {
        let path = normalize(raw).ok_or_else(|| {
            "XDG_RUNTIME_DIR is unset or not a canonical absolute path.".to_owned()
        })?;
        if matches!(path.as_str(), "/" | "/run/pico4-monado") {
            return Err(format!(
                "XDG_RUNTIME_DIR ({path}) is forbidden for unprivileged user sessions."
            ));
        }
        root.lookup(raw, Links::Reject).map_err(|err| {
            format!(
                "XDG_RUNTIME_DIR ({}) failed confinement/symlink check: {}.",
                quote(raw),
                err.1
            )
        })
    };
    let entry = match verify() {
        Ok(entry) => entry,
        Err(err) => return (Err(err), None),
    };
    let mode = entry.stat.st_mode & 0o7777;
    let owner = entry.stat.st_uid;
    let result = if entry.kind() != FileType::Directory
        || mode != 0o700
        || owner != uid
        || !entry.accessible(Access::READ_OK | Access::WRITE_OK | Access::EXEC_OK)
    {
        Err(format!(
            "XDG_RUNTIME_DIR ({raw}) must be owned by uid {uid} with exact mode 0700 (owner rwx); got uid={owner}, mode={mode:04o}."
        ))
    } else {
        Ok(format!(
            "Private mode-0700 user XDG_RUNTIME_DIR verified ({raw})."
        ))
    };
    (result, Some(entry.canonical))
}

fn exclusive(root: &Root, runtime: Option<&str>, pid: u32) -> Result<String, String> {
    let mut conflicts = Vec::new();
    if let Some(dir) = runtime {
        let path = format!("{dir}/monado_comp_ipc");
        if root.lookup(&path, Links::KeepLeaf).is_ok() {
            conflicts.push(format!("existing user IPC socket {path}"));
        }
    }
    if root
        .lookup("/run/pico4-monado/monado_comp_ipc", Links::KeepLeaf)
        .is_ok()
    {
        conflicts
            .push("system Monado socket present at /run/pico4-monado/monado_comp_ipc".to_owned());
    }
    for name in root.names("/proc").unwrap_or_default() {
        let Ok(other) = name.parse::<u32>() else {
            continue;
        };
        if other == pid {
            continue;
        }
        if let Some(comm) = root.text(&format!("/proc/{other}/comm"), 256, true) {
            let comm = comm.trim();
            if [
                "monado-service",
                "vrserver",
                "vrcompositor",
                "vrdashboard",
                "steamvr",
            ]
            .contains(&comm)
            {
                conflicts.push(format!("running process {} (pid {other})", quote(comm)));
            }
        }
    }
    if conflicts.is_empty() {
        Ok("No competing Monado or SteamVR runtime detected.".to_owned())
    } else {
        conflicts.sort();
        Err(format!(
            "Competing XR runtime detected: {}",
            conflicts.join("; ")
        ))
    }
}

pub(super) fn outcome(
    errors: Vec<String>,
    success: impl FnOnce() -> String,
) -> Result<String, String> {
    if errors.is_empty() {
        Ok(success())
    } else {
        Err(errors.join("; "))
    }
}

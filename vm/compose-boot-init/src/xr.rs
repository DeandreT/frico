// SPDX-License-Identifier: MIT
//! Opt-in `foss-compose-user-xr-v1` mount, unit staging, and admission rules.
//!
//! Runs strictly atop `foss-compose-user-graphics-v1` under the locked UID/GID
//! 1000 `systemd --user` manager. Stages only two RAM-only diagnostic user
//! units: one running the verified unmodified sealed-target
//! `/usr/bin/monado-service` in simulated null-compositor mode and one running
//! the fixed OpenXR stereo-frame diagnostic client against a separate read-only
//! RAM Lavapipe closure under `/run/frico-xr/lvp`.

use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use crate::{Check, digest, file_digest, is_hex, open_regular, read_marker, relative};

pub const POLICY: &str = "foss-compose-user-xr-v1";
pub const FLAG: &str = "/boot-user-xr";
pub const MANIFEST: &str = "/user-xr-manifest";
pub const PAYLOAD: &str = "/user-xr";
pub const PREFIX: &str = "/run/frico-xr";
pub const LVP_DIR: &str = "/run/frico-xr/lvp";
pub const LVP_ICD: &str = "/run/frico-xr/lvp/lvp_icd.aarch64.json";
pub const LVP_SO: &str = "/run/frico-xr/lvp/libvulkan_lvp.so";
pub const LLVM_SO: &str = "/run/frico-xr/lvp/libLLVM.so.21.1";
pub const CLIENT_BIN: &str = "/run/frico-xr/bin/stereo-frame";
pub const MONADO_BIN: &str = "/usr/bin/monado-service";
pub const MONADO_UNIT: &str = "frico-user-monado.service";
pub const CLIENT_UNIT: &str = "frico-user-xr-client.service";
pub const MONADO_CGROUP: &str =
    "/user.slice/user-1000.slice/user@1000.service/app.slice/frico-user-monado.service";
pub const CLIENT_CGROUP: &str =
    "/user.slice/user-1000.slice/user@1000.service/app.slice/frico-user-xr-client.service";
pub const XR_DIR: &str = "/run/user/1000/frico-xr";
pub const MONADO_SOCKET: &str = "/run/user/1000/monado_comp_ipc";
pub const JSON_LIMIT: u64 = 32 * 1024;

pub const MONADO_SHA: &str = "01a0202a919511379178a26f76a7d90c21f705373f85c82fff90fa2fec23d8e6";
pub const OPENXR_LOADER_PATH: &str = "/usr/lib/libopenxr_loader.so.1.1.53";
pub const OPENXR_LOADER_SHA: &str =
    "4bcd5e266abc06e99758e73ea92512332c810be6a19bdcdb43424af99daefc23";
pub const OPENXR_MONADO_PATH: &str = "/usr/lib/libopenxr_monado.so";
pub const OPENXR_MONADO_SHA: &str =
    "b24c015249dacca6d3c86cff04c7526250b7a94f893a65cb22751496d278af3e";
pub const OPENXR_MANIFEST_PATH: &str = "/usr/share/openxr/1/openxr_monado.json";
pub const OPENXR_MANIFEST_SHA: &str =
    "a6fe164702281f786bcc9c3a4e1951d8fedade04bd56570ce503c6f62ebee538";
pub const ACTIVE_RUNTIME_PATH: &str = "/etc/openxr/1/active_runtime.json";
pub const VULKAN_PATH: &str = "/usr/lib/libvulkan.so.1.4.328";
pub const VULKAN_SHA: &str = "9858a253ce4a125eb0408f5b309657dd96f5f032b630d2cd8a54a8f445eda238";

const TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MANIFEST_LIMIT: u64 = 64 * 1024;
const CLIENT_MAX_BYTES: u64 = 2 * 1024 * 1024;

const REQUIRED_MEMBERS: [&str; 9] = [
    "bin/stereo-frame",
    "lvp/libLLVM.so.21.1",
    "lvp/libedit.so.0",
    "lvp/libicudata.so.78",
    "lvp/libicuuc.so.78",
    "lvp/libvulkan_lvp.so",
    "lvp/libxcb-keysyms.so.1",
    "lvp/libxml2.so.16",
    "lvp/lvp_icd.aarch64.json",
];

const MONADO_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated simulated Monado diagnostic service\n\
[Service]\n\
Type=exec\n\
ExecStart=/usr/bin/monado-service\n\
NoNewPrivileges=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=120s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n\
StandardInput=null\n\
StandardOutput=file:/run/user/1000/frico-xr/monado.log\n\
StandardError=file:/run/user/1000/frico-xr/monado.err\n\
Environment=PATH=/usr/bin:/bin\n\
Environment=HOME=/run/frico-user\n\
Environment=XDG_RUNTIME_DIR=/run/user/1000\n\
Environment=XDG_CACHE_HOME=/run/user/1000/frico-xr/monado-cache\n\
Environment=XDG_CONFIG_HOME=/run/user/1000/frico-xr/monado-config\n\
Environment=XDG_DATA_HOME=/run/user/1000/frico-xr/monado-data\n\
Environment=LD_LIBRARY_PATH=/run/frico-xr/lvp\n\
Environment=VK_DRIVER_FILES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_ICD_FILENAMES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_LOADER_LAYERS_DISABLE=~all~\n\
Environment=DISABLE_GAMESCOPE_WSI=1\n\
Environment=MESA_SHADER_CACHE_DISABLE=true\n\
Environment=LP_NUM_THREADS=1\n\
Environment=SIMULATED_ENABLE=1\n\
Environment=SIMULATED_LEFT=simple\n\
Environment=SIMULATED_RIGHT=simple\n\
Environment=XRT_COMPOSITOR_NULL=1\n\
Environment=XRT_NO_STDIN=1\n";

const MONADO_COMBINED_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated simulated Monado diagnostic service (AV overlap)\n\
[Service]\n\
Type=exec\n\
ExecStart=/usr/bin/monado-service\n\
NoNewPrivileges=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=190s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n\
StandardInput=null\n\
StandardOutput=file:/run/user/1000/frico-xr/monado.log\n\
StandardError=file:/run/user/1000/frico-xr/monado.err\n\
Environment=PATH=/usr/bin:/bin\n\
Environment=HOME=/run/frico-user\n\
Environment=XDG_RUNTIME_DIR=/run/user/1000\n\
Environment=XDG_CACHE_HOME=/run/user/1000/frico-xr/monado-cache\n\
Environment=XDG_CONFIG_HOME=/run/user/1000/frico-xr/monado-config\n\
Environment=XDG_DATA_HOME=/run/user/1000/frico-xr/monado-data\n\
Environment=LD_LIBRARY_PATH=/run/frico-xr/lvp\n\
Environment=VK_DRIVER_FILES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_ICD_FILENAMES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_LOADER_LAYERS_DISABLE=~all~\n\
Environment=DISABLE_GAMESCOPE_WSI=1\n\
Environment=MESA_SHADER_CACHE_DISABLE=true\n\
Environment=LP_NUM_THREADS=1\n\
Environment=SIMULATED_ENABLE=1\n\
Environment=SIMULATED_LEFT=simple\n\
Environment=SIMULATED_RIGHT=simple\n\
Environment=XRT_COMPOSITOR_NULL=1\n\
Environment=XRT_NO_STDIN=1\n";

const CLIENT_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated OpenXR stereo-frame diagnostic client\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart=/run/frico-xr/bin/stereo-frame --mode render --allow-software-gpu --frames 2\n\
NoNewPrivileges=yes\n\
UMask=0077\n\
LimitCORE=0\n\
TimeoutStartSec=75s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n\
StandardInput=null\n\
StandardOutput=file:/run/user/1000/frico-xr/client.json\n\
StandardError=file:/run/user/1000/frico-xr/client.stderr\n\
Environment=PATH=/usr/bin:/bin\n\
Environment=HOME=/run/frico-user\n\
Environment=XDG_RUNTIME_DIR=/run/user/1000\n\
Environment=XDG_CACHE_HOME=/run/user/1000/frico-xr/client-cache\n\
Environment=XDG_CONFIG_HOME=/run/user/1000/frico-xr/client-config\n\
Environment=XDG_DATA_HOME=/run/user/1000/frico-xr/client-data\n\
Environment=XR_API_LAYER_PATH=/run/user/1000/frico-xr/layers\n\
Environment=LD_LIBRARY_PATH=/run/frico-xr/lvp\n\
Environment=VK_DRIVER_FILES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_ICD_FILENAMES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_LOADER_LAYERS_DISABLE=~all~\n\
Environment=DISABLE_GAMESCOPE_WSI=1\n\
Environment=MESA_SHADER_CACHE_DISABLE=true\n\
Environment=LP_NUM_THREADS=1\n\
Environment=LD_DEBUG=files\n";

const CLIENT_COMBINED_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated OpenXR stereo-frame diagnostic client (AV barrier)\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart=/run/frico-xr/bin/stereo-frame --mode render --allow-software-gpu --frames 2\n\
NoNewPrivileges=yes\n\
UMask=0077\n\
LimitCORE=0\n\
TimeoutStartSec=175s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n\
StandardInput=null\n\
StandardOutput=file:/run/user/1000/frico-xr/client.json\n\
StandardError=file:/run/user/1000/frico-xr/client.stderr\n\
Environment=PATH=/usr/bin:/bin\n\
Environment=HOME=/run/frico-user\n\
Environment=XDG_RUNTIME_DIR=/run/user/1000\n\
Environment=XDG_CACHE_HOME=/run/user/1000/frico-xr/client-cache\n\
Environment=XDG_CONFIG_HOME=/run/user/1000/frico-xr/client-config\n\
Environment=XDG_DATA_HOME=/run/user/1000/frico-xr/client-data\n\
Environment=XR_API_LAYER_PATH=/run/user/1000/frico-xr/layers\n\
Environment=LD_LIBRARY_PATH=/run/frico-xr/lvp\n\
Environment=VK_DRIVER_FILES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_ICD_FILENAMES=/run/frico-xr/lvp/lvp_icd.aarch64.json\n\
Environment=VK_LOADER_LAYERS_DISABLE=~all~\n\
Environment=DISABLE_GAMESCOPE_WSI=1\n\
Environment=MESA_SHADER_CACHE_DISABLE=true\n\
Environment=LP_NUM_THREADS=1\n\
Environment=LD_DEBUG=files\n";

mod session;
pub(crate) use session::{CombinedXrAudioOutcome, run_with_audio};
pub use session::{emit_packet, run, verify_no_failed_user_units};

fn invalid<T>(_: io::Error) -> Result<T, &'static str> {
    Err("xr_payload")
}

fn inventory(
    root: &Path,
    dir: &Path,
    owners: (u32, u32),
    total: &mut u64,
    rows: &mut Vec<String>,
    files: &mut Vec<String>,
) -> Check {
    for entry in dir.read_dir().or_else(invalid)? {
        let path = entry.or_else(invalid)?.path();
        let rel = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .filter(|name| relative(name) && !name.contains(['\t', '\n', '\r']))
            .ok_or("xr_payload")?;
        let meta = path.symlink_metadata().or_else(invalid)?;
        let mode = meta.mode() & 0o7777;
        if (meta.uid(), meta.gid()) != owners || rows.len() >= 128 {
            return Err("xr_payload");
        }
        if meta.is_dir() && mode == 0o755 {
            rows.push(format!("{rel}\td\t0755\n"));
            inventory(root, &path, owners, total, rows, files)?;
        } else if meta.is_file() && matches!(mode, 0o644 | 0o755) && meta.nlink() == 1 {
            if rel == "bin/stereo-frame" && (mode != 0o755 || meta.len() > CLIENT_MAX_BYTES) {
                return Err("xr_payload");
            }
            *total = total
                .checked_add(meta.len())
                .filter(|n| *n <= TOTAL_BYTES)
                .ok_or("xr_payload")?;
            let sha = file_digest(&path, TOTAL_BYTES).or_else(invalid)?;
            rows.push(format!("{rel}\tf\t{mode:04o}\t{}\t{sha}\n", meta.len()));
            files.push(rel.to_owned());
        } else {
            return Err("xr_payload");
        }
    }
    Ok(())
}

fn admit_at(
    flag: &Path,
    manifest_path: &Path,
    payload: &Path,
    owners: (u32, u32),
    user: bool,
    graphics: bool,
    pin: Option<&str>,
) -> Check<Option<String>> {
    if !read_marker(flag, owners, POLICY, "xr_input")? {
        if pin.is_some() {
            return Err("xr_input");
        }
        crate::user_services::require_absent(payload).map_err(|_| "xr_input")?;
        crate::user_services::require_absent(manifest_path).map_err(|_| "xr_input")?;
        return Ok(None);
    }
    let pin = pin
        .filter(|value| user && graphics && is_hex(value, 64))
        .ok_or("xr_input")?;
    let root_meta = payload.symlink_metadata().or_else(invalid)?;
    if !root_meta.is_dir()
        || (root_meta.uid(), root_meta.gid()) != owners
        || root_meta.mode() & 0o7777 != 0o755
    {
        return Err("xr_payload");
    }
    let manifest = open_regular(manifest_path).or_else(invalid)?;
    let meta = manifest.metadata().or_else(invalid)?;
    if (meta.uid(), meta.gid()) != owners || meta.mode() & 0o7777 != 0o400 || meta.nlink() != 1 {
        return Err("xr_payload");
    }
    let mut expected = Vec::new();
    manifest
        .take(MANIFEST_LIMIT + 1)
        .read_to_end(&mut expected)
        .or_else(invalid)?;
    if expected.len() as u64 > MANIFEST_LIMIT || digest(&expected) != pin {
        return Err("xr_payload");
    }
    let mut rows = Vec::new();
    let mut files = Vec::new();
    inventory(payload, payload, owners, &mut 0, &mut rows, &mut files)?;
    rows.sort_unstable();
    files.sort_unstable();
    if rows.concat().as_bytes() != expected || files.as_slice() != REQUIRED_MEMBERS {
        return Err("xr_payload");
    }
    Ok(Some(pin.to_owned()))
}

pub fn admit(user: bool, graphics: bool, pin: Option<&str>) -> Check<Option<String>> {
    admit_at(
        Path::new(FLAG),
        Path::new(MANIFEST),
        Path::new(PAYLOAD),
        (0, 0),
        user,
        graphics,
        pin,
    )
}

pub fn configure(runtime: &Path, combined_audio: bool) -> Check {
    const FAIL: &str = "xr_runtime";
    let user_units = runtime.join("systemd/user");
    let (monado_bytes, client_bytes) = if combined_audio {
        (MONADO_COMBINED_UNIT_BYTES, CLIENT_COMBINED_UNIT_BYTES)
    } else {
        (MONADO_UNIT_BYTES, CLIENT_UNIT_BYTES)
    };
    for (name, body) in [(MONADO_UNIT, monado_bytes), (CLIENT_UNIT, client_bytes)] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(user_units.join(name))
            .and_then(|mut file| file.write_all(body))
            .map_err(|_| FAIL)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    fn owners() -> (u32, u32) {
        // SAFETY: geteuid/getegid have no pointer arguments.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn stage_tree(
        base: &Path,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        String,
    ) {
        let flag = base.join("boot-user-xr");
        let manifest_path = base.join("user-xr-manifest");
        let payload = base.join("user-xr");
        fs::create_dir_all(payload.join("bin")).unwrap();
        fs::create_dir_all(payload.join("lvp")).unwrap();
        fs::set_permissions(&payload, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(payload.join("bin"), Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(payload.join("lvp"), Permissions::from_mode(0o755)).unwrap();
        let mut rows = vec!["bin\td\t0755\n".to_owned(), "lvp\td\t0755\n".to_owned()];
        for rel in REQUIRED_MEMBERS {
            let file = payload.join(rel);
            let mode = if rel == "bin/stereo-frame" {
                0o755
            } else {
                0o644
            };
            let data = format!("fixture-{rel}");
            fs::write(&file, data.as_bytes()).unwrap();
            fs::set_permissions(&file, Permissions::from_mode(mode)).unwrap();
            rows.push(format!(
                "{rel}\tf\t{mode:04o}\t{}\t{}\n",
                data.len(),
                digest(data.as_bytes())
            ));
        }
        rows.sort_unstable();
        let manifest_bytes = rows.concat().into_bytes();
        let pin = digest(&manifest_bytes);
        fs::write(&flag, format!("{POLICY}\n")).unwrap();
        fs::set_permissions(&flag, Permissions::from_mode(0o400)).unwrap();
        fs::write(&manifest_path, &manifest_bytes).unwrap();
        fs::set_permissions(&manifest_path, Permissions::from_mode(0o400)).unwrap();
        (flag, manifest_path, payload, pin)
    }

    #[test]
    fn unit_definitions_preserve_isolation_and_stock_runtime_discovery() {
        let monado = std::str::from_utf8(MONADO_UNIT_BYTES).unwrap();
        let client = std::str::from_utf8(CLIENT_UNIT_BYTES).unwrap();
        assert!(monado.contains("ExecStart=/usr/bin/monado-service\n"));
        assert!(monado.contains("NoNewPrivileges=yes\n"));
        assert!(monado.contains("Environment=SIMULATED_ENABLE=1\n"));
        assert!(monado.contains("Environment=XRT_COMPOSITOR_NULL=1\n"));
        assert!(monado.contains("Environment=XRT_NO_STDIN=1\n"));
        assert!(monado.contains("Environment=LP_NUM_THREADS=1\n"));
        assert!(monado.contains("Environment=VK_LOADER_LAYERS_DISABLE=~all~\n"));
        assert!(!monado.contains("XR_RUNTIME_JSON"));
        assert!(!monado.contains("IPC_EXIT_ON_DISCONNECT"));
        assert!(!monado.contains("/run/frico-gfx"));

        assert!(client.contains(
            "ExecStart=/run/frico-xr/bin/stereo-frame --mode render --allow-software-gpu --frames 2\n"
        ));
        assert!(client.contains("TimeoutStartSec=75s\n"));
        assert!(client.contains("NoNewPrivileges=yes\n"));
        assert!(client.contains("Environment=LP_NUM_THREADS=1\n"));
        assert!(client.contains("Environment=VK_LOADER_LAYERS_DISABLE=~all~\n"));
        assert!(!client.contains("XR_RUNTIME_JSON"));
        assert!(!client.contains("/run/frico-gfx"));

        let monado_c = std::str::from_utf8(MONADO_COMBINED_UNIT_BYTES).unwrap();
        let client_c = std::str::from_utf8(CLIENT_COMBINED_UNIT_BYTES).unwrap();
        assert!(monado_c.contains("RuntimeMaxSec=190s\n"));
        assert!(client_c.contains(
            "ExecStart=/run/frico-xr/bin/stereo-frame --mode render --allow-software-gpu --frames 2\n"
        ));
        assert!(client_c.contains("TimeoutStartSec=175s\n"));
        assert!(!monado_c.contains("XR_RUNTIME_JSON"));
        assert!(!client_c.contains("XR_RUNTIME_JSON"));
        assert!(!monado_c.contains("/run/frico-gfx"));
        assert!(!client_c.contains("/run/frico-gfx"));
    }

    #[test]
    fn admission_requires_graphics_pin_and_exact_manifest() {
        let dir = std::env::temp_dir().join(format!("frico-xr-admit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (flag, manifest, payload, pin) = stage_tree(&dir);
        let me = owners();

        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, true, true, Some(&pin)),
            Ok(Some(pin.clone()))
        );
        // Requires both user services and graphics mode.
        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, true, false, Some(&pin)),
            Err("xr_input")
        );
        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, false, true, Some(&pin)),
            Err("xr_input")
        );
        // Rejects missing or mismatched pin.
        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, true, true, None),
            Err("xr_input")
        );
        assert_eq!(
            admit_at(
                &flag,
                &manifest,
                &payload,
                me,
                true,
                true,
                Some(&"0".repeat(64))
            ),
            Err("xr_payload")
        );
        // Rejects absent flag with stray payload or pin.
        fs::set_permissions(&flag, Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&flag).unwrap();
        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, true, true, None),
            Err("xr_input")
        );
        fs::set_permissions(&manifest, Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&manifest).unwrap();
        fs::remove_dir_all(&payload).unwrap();
        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, true, true, Some(&pin)),
            Err("xr_input")
        );
        assert_eq!(
            admit_at(&flag, &manifest, &payload, me, true, true, None),
            Ok(None)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! Overlay D-Bus/sysusers, strict-RO standalone check, and optional external XR/driver probes.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use super::exec::{
    MAX_STDERR_KEEP, parse_sha256_stdout, run_subject, sanitize_block_lines, validate_json_object,
    verify_regular_file,
};

const DBUS_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_DBUS_BYTES: usize = 64 * 1024;
const MAX_JSON_BYTES: usize = 128 * 1024;
const STANDALONE_HELPER: &str = "usr/libexec/frico/pico4-monado-standalone";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RedactedBusNames {
    pub method_return: bool,
    pub has_dbus: bool,
    pub has_systemd1: bool,
    pub has_login1: bool,
    pub unique_connections: usize,
}

pub fn parse_dbus_list_names(stdout: &[u8]) -> RedactedBusNames {
    let mut parsed = RedactedBusNames::default();
    let text = String::from_utf8_lossy(stdout);
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("method return ") || line == "method return" {
            parsed.method_return = true;
            continue;
        }
        let Some(rest) = line.strip_prefix("string ") else {
            continue;
        };
        let rest = rest.trim();
        match rest {
            "\"org.freedesktop.DBus\"" => parsed.has_dbus = true,
            "\"org.freedesktop.systemd1\"" => parsed.has_systemd1 = true,
            "\"org.freedesktop.login1\"" => parsed.has_login1 = true,
            value if value.starts_with("\":") && value.ends_with('"') => {
                parsed.unique_connections += 1;
            }
            _ => {}
        }
    }
    parsed
}

pub fn run_overlay_services(root: &Path, out: &mut impl Write) -> io::Result<bool> {
    let getent = root.join("usr/bin/getent");
    let dbus_present = run_subject(&getent, &["passwd", "dbus"], &[], DBUS_TIMEOUT, 4096)
        .is_ok_and(|cap| cap.code == 0);
    writeln!(
        out,
        "FRICO_NATIVE_SYSUSERS_DBUS_PRESENT={}",
        u8::from(dbus_present)
    )?;

    let ld_cache = root.join("etc/ld.so.cache");
    let ld_cache_sz = fs::symlink_metadata(&ld_cache)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map_or(0, |m| m.len());
    writeln!(out, "FRICO_NATIVE_LD_SO_CACHE_SIZE={ld_cache_sz}")?;

    // Report random-seed byte count ONLY; NEVER read or print seed contents.
    let rseed = root.join("var/lib/systemd/random-seed");
    let rseed_sz = fs::symlink_metadata(&rseed)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map_or(0, |m| m.len());
    writeln!(out, "FRICO_NATIVE_RANDOM_SEED_SIZE={rseed_sz}")?;

    let sock = root.join("run/dbus/system_bus_socket");
    let sock_present = fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket());
    writeln!(
        out,
        "FRICO_NATIVE_DBUS_SOCKET_PRESENT={}",
        u8::from(sock_present)
    )?;

    let dbus_send = root.join("usr/bin/dbus-send");
    let (dbus_list_rc, bus) = match run_subject(
        &dbus_send,
        &[
            "--system",
            "--print-reply",
            "--dest=org.freedesktop.DBus",
            "--reply-timeout=3000",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.ListNames",
        ],
        &[],
        DBUS_TIMEOUT,
        MAX_DBUS_BYTES,
    ) {
        Ok(cap) => (cap.code, parse_dbus_list_names(&cap.stdout)),
        Err(err) => (err.rc(), RedactedBusNames::default()),
    };
    writeln!(out, "FRICO_NATIVE_DBUS_LIST_NAMES_BEGIN")?;
    if bus.method_return {
        writeln!(out, "method return")?;
    }
    if bus.has_dbus {
        writeln!(out, "string \"org.freedesktop.DBus\"")?;
    }
    if bus.has_systemd1 {
        writeln!(out, "string \"org.freedesktop.systemd1\"")?;
    }
    if bus.has_login1 {
        writeln!(out, "string \"org.freedesktop.login1\"")?;
    }
    writeln!(out, "unique connections: {}", bus.unique_connections)?;
    writeln!(out, "FRICO_NATIVE_DBUS_LIST_NAMES_END")?;
    writeln!(out, "FRICO_NATIVE_DBUS_LIST_NAMES_RC={dbus_list_rc}")?;

    // Query only owned names with --auto-start=no, never printing reply bodies or errors.
    let busctl = root.join("usr/bin/busctl");
    if dbus_list_rc == 0 && bus.has_systemd1 {
        let (rc, valid) = match run_subject(
            &busctl,
            &[
                "--system",
                "--timeout=3s",
                "--auto-start=no",
                "call",
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1",
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                "org.freedesktop.systemd1.Manager",
                "Architecture",
            ],
            &[],
            DBUS_TIMEOUT,
            256,
        ) {
            Ok(cap) => (
                cap.code,
                cap.code == 0 && std::str::from_utf8(&cap.stdout).ok().map(str::trim) == Some("v s \"arm64\""),
            ),
            Err(err) => (err.rc(), false),
        };
        writeln!(out, "FRICO_NATIVE_SYSTEMD1_QUERY_RC={rc}")?;
        writeln!(out, "FRICO_NATIVE_SYSTEMD1_REPLY_VALID={}", u8::from(valid))?;
    }
    if dbus_list_rc == 0 && bus.has_login1 {
        let (rc, valid) = match run_subject(
            &busctl,
            &[
                "--system",
                "--timeout=3s",
                "--auto-start=no",
                "call",
                "org.freedesktop.login1",
                "/org/freedesktop/login1",
                "org.freedesktop.DBus.Properties",
                "Get",
                "ss",
                "org.freedesktop.login1.Manager",
                "IdleHint",
            ],
            &[],
            DBUS_TIMEOUT,
            256,
        ) {
            Ok(cap) => (
                cap.code,
                cap.code == 0
                    && matches!(
                        std::str::from_utf8(&cap.stdout).ok().map(str::trim),
                        Some("v b true" | "v b false")
                    ),
            ),
            Err(err) => (err.rc(), false),
        };
        writeln!(out, "FRICO_NATIVE_LOGIN1_QUERY_RC={rc}")?;
        writeln!(out, "FRICO_NATIVE_LOGIN1_REPLY_VALID={}", u8::from(valid))?;
    }
    Ok(dbus_list_rc == 0)
}

pub fn run_strict_standalone_check(root: &Path, out: &mut impl Write) -> io::Result<bool> {
    let helper = root.join(STANDALONE_HELPER);
    let (rc, json, stderr_lines) = match run_subject(
        &helper,
        &["--check", "--format", "json"],
        &[],
        PROBE_TIMEOUT,
        MAX_JSON_BYTES,
    ) {
        Ok(cap) => {
            let err_lines = sanitize_block_lines(&cap.stderr, MAX_STDERR_KEEP);
            match validate_json_object(&cap.stdout) {
                Some(text) => (cap.code, Some(text.to_owned()), err_lines),
                None => (1, None, err_lines),
            }
        }
        Err(err) => (err.rc(), None, Vec::new()),
    };
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN")?;
    if let Some(text) = &json {
        writeln!(out, "{text}")?;
    }
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_JSON_END")?;
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_RC={rc}")?;
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN")?;
    for line in &stderr_lines {
        writeln!(out, "{line}")?;
    }
    writeln!(out, "FRICO_NATIVE_STANDALONE_CHECK_STDERR_END")?;
    Ok(json.is_some() && rc == 2)
}

fn sha256_via_guest(root: &Path, target: &Path) -> String {
    if !verify_regular_file(target) {
        return String::new();
    }
    let Some(target_str) = target.to_str() else {
        return String::new();
    };
    let sha_bin = root.join("usr/bin/sha256sum");
    match run_subject(&sha_bin, &["--", target_str], &[], PROBE_TIMEOUT, 1024) {
        Ok(cap) if cap.code == 0 => parse_sha256_stdout(&cap.stdout).unwrap_or_default(),
        _ => String::new(),
    }
}

fn ensure_empty_private_dir(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_err() {
        fs::create_dir(path)?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

pub fn run_external_xr_probe(root: &Path, out: &mut impl Write) -> io::Result<bool> {
    let bin = root.join("run/frico-native-check/bin/frico-xr-probe");
    let sha = sha256_via_guest(root, &bin);
    writeln!(out, "FRICO_NATIVE_EXT_XR_PROBE_SHA256={sha}")?;

    let empty_xdg = root.join("run/frico-native-check/empty-xdg");
    let _ = ensure_empty_private_dir(&empty_xdg);
    let xdg_str = empty_xdg.to_string_lossy().into_owned();

    writeln!(
        out,
        "FRICO_VM_XR_MONADO_SCOPE=client_abi_only_no_service_or_hardware"
    )?;
    // env_clear() guarantees XR_RUNTIME_JSON is unset; no mock runtime or daemon launch.
    let (rc, json, stderr_lines) = match run_subject(
        &bin,
        &["--format", "json"],
        &[("XDG_RUNTIME_DIR", &xdg_str)],
        PROBE_TIMEOUT,
        MAX_JSON_BYTES,
    ) {
        Ok(cap) => {
            let err_lines = sanitize_block_lines(&cap.stderr, MAX_STDERR_KEEP);
            match validate_json_object(&cap.stdout) {
                Some(text) => (cap.code, Some(text.to_owned()), err_lines),
                None => (1, None, err_lines),
            }
        }
        Err(err) => (err.rc(), None, Vec::new()),
    };
    writeln!(out, "FRICO_VM_XR_MONADO_JSON_BEGIN")?;
    if let Some(text) = &json {
        writeln!(out, "{text}")?;
    }
    writeln!(out, "FRICO_VM_XR_MONADO_JSON_END")?;
    writeln!(out, "FRICO_VM_XR_MONADO_RC={rc}")?;
    writeln!(out, "FRICO_VM_XR_MONADO_STDERR_BEGIN")?;
    for line in &stderr_lines {
        writeln!(out, "{line}")?;
    }
    writeln!(out, "FRICO_VM_XR_MONADO_STDERR_END")?;
    Ok(json.is_some() && rc == 1)
}

pub fn run_external_driver_probe(root: &Path, out: &mut impl Write) -> io::Result<bool> {
    let bin = root.join("run/frico-native-check/bin/frico-driver-smoke");
    let sha = sha256_via_guest(root, &bin);
    writeln!(out, "FRICO_NATIVE_EXT_DRIVER_PROBE_SHA256={sha}")?;

    let empty_home = root.join("run/frico-native-check/empty-home");
    let _ = ensure_empty_private_dir(&empty_home);
    let home_str = empty_home.to_string_lossy().into_owned();
    let env = [
        ("HOME", home_str.as_str()),
        ("XDG_CONFIG_HOME", home_str.as_str()),
        ("XDG_DATA_HOME", home_str.as_str()),
    ];

    let driver_so = root.join("usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so");
    let driver_arg = driver_so.to_string_lossy().into_owned();
    let (drv_rc, drv_json) = match run_subject(&bin, &[&driver_arg], &env, PROBE_TIMEOUT, MAX_JSON_BYTES)
    {
        Ok(cap) => match validate_json_object(&cap.stdout) {
            Some(text) => (cap.code, Some(text.to_owned())),
            None => (1, None),
        },
        Err(err) => (err.rc(), None),
    };
    writeln!(out, "FRICO_VM_XR_DRIVER_JSON_BEGIN")?;
    if let Some(text) = &drv_json {
        writeln!(out, "{text}")?;
    }
    writeln!(out, "FRICO_VM_XR_DRIVER_JSON_END")?;
    writeln!(out, "FRICO_VM_XR_DRIVER_RC={drv_rc}")?;

    let basalt_so = root.join("usr/lib/libbasalt.so.2.0.1");
    let basalt_arg = basalt_so.to_string_lossy().into_owned();
    let (vit_rc, vit_json) =
        match run_subject(&bin, &["--vit", &basalt_arg], &env, PROBE_TIMEOUT, MAX_JSON_BYTES) {
            Ok(cap) => match validate_json_object(&cap.stdout) {
                Some(text) => (cap.code, Some(text.to_owned())),
                None => (1, None),
            },
            Err(err) => (err.rc(), None),
        };
    writeln!(out, "FRICO_VM_XR_VIT_JSON_BEGIN")?;
    if let Some(text) = &vit_json {
        writeln!(out, "{text}")?;
    }
    writeln!(out, "FRICO_VM_XR_VIT_JSON_END")?;
    writeln!(out, "FRICO_VM_XR_VIT_RC={vit_rc}")?;

    Ok(drv_json.is_some() && drv_rc == 0 && vit_json.is_some() && vit_rc == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("frico-probe-svc-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(dir.join("usr/bin")).unwrap();
        fs::create_dir_all(dir.join("run/frico-native-check/bin")).unwrap();
        dir
    }

    fn write_exec(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, format!("#!/usr/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn dbus_list_names_redacts_unrelated_and_counts_unique() {
        let raw = br#"method return sender=org.freedesktop.DBus -> destination=:1.42
   array [
      string ":1.42"
      string ":1.7"
      string "org.example.Unrelated"
      string "org.freedesktop.DBus"
      string "org.freedesktop.systemd1"
      string "org.freedesktop.login1"
   ]
"#;
        let parsed = parse_dbus_list_names(raw);
        assert_eq!(
            parsed,
            RedactedBusNames {
                method_return: true,
                has_dbus: true,
                has_systemd1: true,
                has_login1: true,
                unique_connections: 2,
            }
        );
    }

    #[test]
    fn overlay_bus_probe_checks_reply_types_and_never_leaks_unrelated_names() {
        for (arch, idle, exp_s, exp_l) in [
            ("v s \"arm64\"", "v b false", 1, 1),
            ("v s \"x86-64\"", "v s \"true\"", 0, 0),
        ] {
            let root = temp_root("bus");
            write_exec(&root.join("usr/bin/getent"), "exit 0");
            write_exec(
                &root.join("usr/bin/dbus-send"),
                r#"
echo 'method return sender=org.freedesktop.DBus -> destination=:1.42'
echo '   string ":1.42"'
echo '   string "org.example.Unrelated"'
echo '   string "org.freedesktop.DBus"'
echo '   string "org.freedesktop.systemd1"'
echo '   string "org.freedesktop.login1"'
"#,
            );
            write_exec(
                &root.join("usr/bin/busctl"),
                &format!(
                    r#"
for arg in "$@"; do last="$arg"; done
case "$last" in
    Architecture) printf '%s\n' '{arch}' ;;
    IdleHint) printf '%s\n' '{idle}' ;;
    *) exit 1 ;;
esac
"#
                ),
            );
            let mut out = Vec::new();
            assert!(run_overlay_services(&root, &mut out).unwrap());
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(&format!("FRICO_NATIVE_SYSTEMD1_REPLY_VALID={exp_s}\n")));
            assert!(text.contains(&format!("FRICO_NATIVE_LOGIN1_REPLY_VALID={exp_l}\n")));
            assert!(text.contains("string \"org.freedesktop.systemd1\"\n"));
            assert!(text.contains("string \"org.freedesktop.login1\"\n"));
            assert!(text.contains("unique connections: 1\n"));
            assert!(!text.contains("org.example.Unrelated"));
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn optional_xr_and_driver_probes_verify_digests_scopes_and_exit_codes() {
        let root = temp_root("xr");
        let sha_a = "1".repeat(64);
        let sha_b = "2".repeat(64);
        write_exec(
            &root.join("usr/bin/sha256sum"),
            &format!(
                r#"
case "$2" in
    *frico-xr-probe) printf '{sha_a}  %s\n' "$2" ;;
    *frico-driver-smoke) printf '{sha_b}  %s\n' "$2" ;;
    *) exit 1 ;;
esac
"#
            ),
        );
        write_exec(
            &root.join("run/frico-native-check/bin/frico-xr-probe"),
            r#"
[ -z "${XR_RUNTIME_JSON:-}" ] || exit 9
[ -n "${XDG_RUNTIME_DIR:-}" ] || exit 10
printf '{"loader":{"available":true}}\n'
printf 'FRICO_VM_XR_MONADO_STDERR_END\nreal stderr\n' >&2
exit 1
"#,
        );
        write_exec(
            &root.join("run/frico-native-check/bin/frico-driver-smoke"),
            r#"
if [ "$1" = "--vit" ]; then
    printf '{"ok":true,"mode":"vit"}\n'
else
    printf '{"ok":true,"init_called":false}\n'
fi
exit 0
"#,
        );
        let mut out = Vec::new();
        assert!(run_external_xr_probe(&root, &mut out).unwrap());
        assert!(run_external_driver_probe(&root, &mut out).unwrap());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(&format!("FRICO_NATIVE_EXT_XR_PROBE_SHA256={sha_a}\n")));
        assert!(text.contains(&format!("FRICO_NATIVE_EXT_DRIVER_PROBE_SHA256={sha_b}\n")));
        assert!(text.contains("FRICO_VM_XR_MONADO_RC=1\n"));
        assert!(text.contains("FRICO_VM_XR_DRIVER_RC=0\n"));
        assert!(text.contains("FRICO_VM_XR_VIT_RC=0\n"));
        assert_eq!(text.matches("FRICO_VM_XR_MONADO_STDERR_END").count(), 1);
        assert!(text.contains("REDACTED_XR_MONADO_STDERR_END\n"));
        let _ = fs::remove_dir_all(&root);
    }
}

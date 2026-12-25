// SPDX-License-Identifier: MIT
//! Opt-in `foss-compose-user-services-v1` (#241): the fixed RAM-only user-service
//! payload, one fixed locked ephemeral account, and the post-handoff proof that the
//! stock PAM-backed `user@.service` manager runs unprivileged.
//!
//! The payload is verified against the compiled host policy before anything is
//! written. Nothing here accepts paths, units, commands, or destinations at runtime.

pub(crate) mod parse;
mod proof;

pub use proof::verify_all;

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use crate::user_policy::{self, AGGREGATE_PAYLOAD_BYTES, REGULAR_FILES, SYMLINKS};
use crate::{
    Check, USER_SERVICES_POLICY, bounded_read_path, file_digest, open_regular, read_marker,
};

pub const USER_UID: u32 = 1000;
pub const USER_NAME: &str = "frico-user";
pub const USER_HOME: &str = "/run/frico-user";
pub const USER_UNIT: &str = "user@1000.service";
pub const RUNTIME_DIR_UNIT: &str = "user-runtime-dir@1000.service";
pub const PROBE_EXEC: &str = "/usr/bin/sleep";
pub const PROBE_EXEC_SHA: &str = "b71d3f27be315507b4d9f154e928b85a6e693ddfdebf6a956575a9390a191cd5";
pub const RUNTIME_DIR_HELPER: &str = "/usr/lib/systemd/systemd-user-runtime-dir";
pub const RUNTIME_DIR_HELPER_SHA: &str =
    "13449cd0960c8e3ebdea01bc4b2a150548c50d786c91bec2726be1b4a187baa1";

/// Exact sealed-base `/etc/passwd` and `/etc/group` contents before RAM copy-up.
const BASE_PASSWD: &[u8] = b"root:x:0:0::/root:/bin/bash\n";
const BASE_GROUP: &[u8] = b"root:x:0:root\n";

/// The only account this mode stages: a locked (`!*`), non-shadowed, non-login
/// entry appended into RAM upper `/etc/passwd` and `/etc/group` with a RAM home.
/// Leaving the password field locked and non-shadowed (`!*` rather than `x`)
/// preserves stock Linux-PAM 1.7.1 `pam_unix(systemd-user:account)` behavior
/// without requiring the SUID/SGID `unix_chkpwd` helper or any static shadow data.
pub const PASSWD_LINE: &str =
    "frico-user:!*:1000:1000:Frico user service proof:/run/frico-user:/usr/bin/false";
pub const GROUP_LINE: &str = "frico-user:!*:1000:";

/// Stock sealed-base units linked unchanged. `user@.service` and
/// `user-runtime-dir@.service` keep their default dependencies, which require
/// the stock `sysinit.target` and order after `basic.target`.
const BASE_UNIT_PINS: [(&str, &str); 3] = [
    (
        "/usr/lib/systemd/system/user.slice",
        "502efa90338cff5781e7d63195906700a868094154864add8f38d252feed2715",
    ),
    (
        "/usr/lib/systemd/system/sysinit.target",
        "4d7fdd6b1a2f15647d69d886519c7809ed3adc493e8bd5bb3f88d360dda965eb",
    ),
    (
        "/usr/lib/systemd/system/basic.target",
        "7d97dda25769ba30dff93d7aa2818151d968c843281767b720b3eabf09563f0b",
    ),
];

/// The fixed harmless unprivileged service started by the user manager.
const PROBE_UNIT: &str = "\
[Unit]
Description=Frico unprivileged user service probe
[Service]
Type=exec
ExecStart=/usr/bin/sleep infinity
NoNewPrivileges=yes
";

/// Stock unit files (payload or sealed base) linked verbatim into the RAM unit
/// path. Their bytes are never copied or edited.
const STOCK_UNIT_LINKS: [(&str, &str); 6] = [
    (
        "systemd/system/user@.service",
        "/usr/lib/systemd/system/user@.service",
    ),
    (
        "systemd/system/user-runtime-dir@.service",
        "/usr/lib/systemd/system/user-runtime-dir@.service",
    ),
    (
        "systemd/system/user.slice",
        "/usr/lib/systemd/system/user.slice",
    ),
    (
        "systemd/system/sysinit.target",
        "/usr/lib/systemd/system/sysinit.target",
    ),
    (
        "systemd/system/basic.target",
        "/usr/lib/systemd/system/basic.target",
    ),
    (
        "systemd/system/user-.slice.d/10-defaults.conf",
        "/usr/lib/systemd/system/user-.slice.d/10-defaults.conf",
    ),
];

pub fn read_flag(path: &Path, owners: (u32, u32)) -> Check<bool> {
    read_marker(path, owners, USER_SERVICES_POLICY, "user_services_input")
}

/// Minimal and services modes never consume a payload; its presence fails closed.
pub fn require_absent(path: &Path) -> Check {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err("user_payload_unexpected"),
    }
}

/// Verify the compiled policy and the exact concatenated payload bytes.
pub fn verify_payload(data: &[u8]) -> Check {
    if !user_policy::validate_policy_invariants()
        || user_policy::hex_encode(&user_policy::compute_spec_identity_sha256())
            != user_policy::SPEC_IDENTITY_SHA256
    {
        return Err("user_payload_policy");
    }
    user_policy::verify_concatenated_payload(data).map_err(|_| "user_payload_pin")
}

/// Read the fixed root-owned mode-0400 initramfs payload and verify it.
pub fn load_payload(path: &Path, owners: (u32, u32)) -> Check<Vec<u8>> {
    const FAIL: &str = "user_payload_input";
    let st = fs::symlink_metadata(path).map_err(|_| FAIL)?;
    if !st.is_file()
        || (st.uid(), st.gid()) != owners
        || st.mode() & 0o7777 != 0o400
        || st.len() != AGGREGATE_PAYLOAD_BYTES as u64
    {
        return Err(FAIL);
    }
    let file = open_regular(path).map_err(|_| FAIL)?;
    let opened = file.metadata().map_err(|_| FAIL)?;
    if (opened.dev(), opened.ino(), opened.len()) != (st.dev(), st.ino(), st.len()) {
        return Err(FAIL);
    }
    let mut data = Vec::with_capacity(AGGREGATE_PAYLOAD_BYTES);
    file.take(AGGREGATE_PAYLOAD_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| FAIL)?;
    verify_payload(&data)?;
    Ok(data)
}

fn prepare_parent(root: &Path, rel: &str) -> Check<PathBuf> {
    const FAIL: &str = "user_payload_materialize";
    let (parent, _) = rel.rsplit_once('/').ok_or(FAIL)?;
    let mut current = root.to_path_buf();
    for part in parent.split('/') {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .mode(0o755)
                    .create(&current)
                    .and_then(|()| fs::set_permissions(&current, Permissions::from_mode(0o755)))
                    .map_err(|_| FAIL)?;
            }
            _ => return Err(FAIL),
        }
    }
    Ok(root.join(rel))
}

/// Create the 40 verified files and 3 compiled symlinks below the writable
/// overlay root. Every write lands in the RAM upper; an existing lower path
/// (collision) fails closed because creation is exclusive.
pub fn materialize(root: &Path, payload: &[u8]) -> Check {
    const FAIL: &str = "user_payload_materialize";
    let entries = user_policy::split_verified_payload(payload).map_err(|_| "user_payload_pin")?;
    for (spec, bytes) in entries {
        let target = prepare_parent(root, spec.path)?;
        let mode = u32::from(spec.mode);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&target)
            .map_err(|_| FAIL)?;
        file.write_all(bytes)
            .and_then(|()| file.set_permissions(Permissions::from_mode(mode)))
            .map_err(|_| FAIL)?;
    }
    for link in &SYMLINKS {
        symlink(link.linkname, prepare_parent(root, link.path)?).map_err(|_| FAIL)?;
    }
    Ok(())
}

fn append_base_db(root: &Path, rel: &str, expected_base: &[u8], line: &str) -> Check {
    const FAIL: &str = "user_account_stage";
    let path = root.join(rel);
    let meta = fs::symlink_metadata(&path).map_err(|_| FAIL)?;
    if !meta.is_file()
        || meta.mode() & 0o7777 != 0o644
        || meta.len() != expected_base.len() as u64
        || bounded_read_path(&path, expected_base.len() as u64).map_err(|_| FAIL)? != expected_base
    {
        return Err(FAIL);
    }
    let mut file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| FAIL)?;
    writeln!(file, "{line}").map_err(|_| FAIL)
}

/// Append the single fixed locked non-shadowed user entry into the writable
/// overlay's RAM upper `/etc/passwd` and `/etc/group`, leaving the sealed lower
/// untouched and confirming no shadow file or `unix_chkpwd` helper is present.
pub fn stage_account(root: &Path) -> Check {
    const FAIL: &str = "user_account_stage";
    for forbidden in ["etc/shadow", "usr/bin/unix_chkpwd"] {
        if !fs::symlink_metadata(root.join(forbidden))
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            return Err(FAIL);
        }
    }
    append_base_db(root, "etc/passwd", BASE_PASSWD, PASSWD_LINE)?;
    append_base_db(root, "etc/group", BASE_GROUP, GROUP_LINE)
}

fn runtime_dir(path: &Path, mode: u32) -> Check {
    DirBuilder::new()
        .mode(mode)
        .create(path)
        .and_then(|()| fs::set_permissions(path, Permissions::from_mode(mode)))
        .map_err(|_| "stage_runtime")
}

fn runtime_file(path: &Path, data: &[u8], mode: u32) -> Check {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.set_permissions(Permissions::from_mode(mode))
        })
        .map_err(|_| "stage_runtime")
}

/// Stage the RAM home, fixed user probe unit, and stock unit links in the
/// runtime tmpfs that becomes `/run` after `switch_root`.
pub fn stage(runtime: &Path) -> Check {
    for (rel, mode) in [
        ("systemd/user", 0o755),
        ("systemd/user/default.target.wants", 0o755),
        ("systemd/system/user-.slice.d", 0o755),
        ("frico-user", 0o700),
    ] {
        runtime_dir(&runtime.join(rel), mode)?;
    }
    std::os::unix::fs::chown(runtime.join("frico-user"), Some(USER_UID), Some(USER_UID))
        .map_err(|_| "stage_runtime")?;
    runtime_file(
        &runtime.join("systemd/user/frico-user-probe.service"),
        PROBE_UNIT.as_bytes(),
        0o444,
    )?;
    symlink(
        "/run/systemd/user/frico-user-probe.service",
        runtime.join("systemd/user/default.target.wants/frico-user-probe.service"),
    )
    .map_err(|_| "stage_runtime")?;
    for (rel, target) in STOCK_UNIT_LINKS {
        symlink(target, runtime.join(rel)).map_err(|_| "stage_runtime")?;
    }
    Ok(())
}

/// Witness side: every payload entry exists in the merged root and the RAM
/// upper with exact bytes, mode, and root ownership, and in neither lower nor
/// the read-only inspection view. Stock unit links still name the stock files.
pub(crate) fn verify_layers(backing: &str) -> Check {
    const FAIL: &str = "usr_payload";
    let absent = |rel: &str| {
        ["system", "target", "merged"].iter().all(|layer| {
            fs::symlink_metadata(format!("{backing}/{layer}/{rel}"))
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        })
    };
    for spec in &REGULAR_FILES {
        for root in ["/".to_owned(), format!("{backing}/ram/upper/")] {
            let path = format!("{root}{}", spec.path);
            let meta = fs::symlink_metadata(&path).map_err(|_| FAIL)?;
            if !meta.is_file()
                || meta.mode() & 0o7777 != u32::from(spec.mode)
                || (meta.uid(), meta.gid(), meta.nlink()) != (0, 0, 1)
                || meta.len() != spec.size_bytes as u64
                || file_digest(&path, spec.size_bytes as u64).map_err(|_| FAIL)? != spec.sha256
            {
                return Err(FAIL);
            }
        }
        if !absent(spec.path) {
            return Err(FAIL);
        }
    }
    for link in &SYMLINKS {
        for root in ["/".to_owned(), format!("{backing}/ram/upper/")] {
            let path = format!("{root}{}", link.path);
            let meta = fs::symlink_metadata(&path).map_err(|_| FAIL)?;
            if !meta.file_type().is_symlink()
                || (meta.uid(), meta.gid()) != (0, 0)
                || fs::read_link(&path).map_err(|_| FAIL)? != Path::new(link.linkname)
            {
                return Err(FAIL);
            }
        }
        if !absent(link.path) {
            return Err(FAIL);
        }
    }
    for (rel, target) in STOCK_UNIT_LINKS {
        if fs::read_link(format!("/run/{rel}")).map_err(|_| FAIL)? != Path::new(target) {
            return Err(FAIL);
        }
    }
    for (path, sha) in BASE_UNIT_PINS {
        if file_digest(path, 64 * 1024).map_err(|_| FAIL)? != sha {
            return Err(FAIL);
        }
    }
    if file_digest(RUNTIME_DIR_HELPER, 8 * 1024 * 1024).map_err(|_| FAIL)? != RUNTIME_DIR_HELPER_SHA
    {
        return Err(FAIL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_policy_is_consistent_and_payload_is_strict() {
        assert!(user_policy::validate_policy_invariants());
        assert_eq!(
            user_policy::hex_encode(&user_policy::compute_spec_identity_sha256()),
            "582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb"
        );
        assert_eq!(
            user_policy::AGGREGATE_PAYLOAD_SHA256,
            "c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140"
        );
        assert_eq!(verify_payload(&[]), Err("user_payload_pin"));
        let wrong = vec![0u8; AGGREGATE_PAYLOAD_BYTES];
        assert_eq!(verify_payload(&wrong), Err("user_payload_pin"));
    }

    #[test]
    fn fixed_staging_text_names_only_fixed_identities() {
        assert!(PASSWD_LINE.starts_with("frico-user:!*:1000:1000:"));
        assert!(!PASSWD_LINE.contains("/home"));
        assert!(PASSWD_LINE.ends_with(":/run/frico-user:/usr/bin/false"));
        assert_eq!(GROUP_LINE, "frico-user:!*:1000:");
        assert!(PROBE_UNIT.contains("ExecStart=/usr/bin/sleep infinity\n"));
        assert!(!PROBE_UNIT.contains("User="));
        for (rel, target) in STOCK_UNIT_LINKS {
            assert!(rel.starts_with("systemd/system/"));
            assert!(target.starts_with("/usr/lib/systemd/system/"));
        }
    }

    #[test]
    fn stage_account_appends_locked_entry_and_refuses_shadow_or_helper() {
        let dir = std::env::temp_dir().join(format!("frico-user-acct-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/passwd"), BASE_PASSWD).unwrap();
        fs::write(dir.join("etc/group"), BASE_GROUP).unwrap();
        fs::set_permissions(dir.join("etc/passwd"), Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(dir.join("etc/group"), Permissions::from_mode(0o644)).unwrap();
        assert_eq!(stage_account(&dir), Ok(()));
        assert_eq!(
            fs::read_to_string(dir.join("etc/passwd")).unwrap(),
            format!("root:x:0:0::/root:/bin/bash\n{PASSWD_LINE}\n")
        );
        assert_eq!(
            fs::read_to_string(dir.join("etc/group")).unwrap(),
            format!("root:x:0:root\n{GROUP_LINE}\n")
        );
        // Running a second time fails because etc/passwd no longer matches base.
        assert_eq!(stage_account(&dir), Err("user_account_stage"));
        // Presence of etc/shadow or usr/bin/unix_chkpwd fails closed.
        fs::write(dir.join("etc/passwd"), BASE_PASSWD).unwrap();
        fs::write(dir.join("etc/group"), BASE_GROUP).unwrap();
        fs::write(dir.join("etc/shadow"), b"root:*:::::::\n").unwrap();
        assert_eq!(stage_account(&dir), Err("user_account_stage"));
        fs::remove_file(dir.join("etc/shadow")).unwrap();
        fs::create_dir_all(dir.join("usr/bin")).unwrap();
        fs::write(dir.join("usr/bin/unix_chkpwd"), b"helper").unwrap();
        assert_eq!(stage_account(&dir), Err("user_account_stage"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn payload_marker_and_payload_metadata_fail_closed() {
        let dir = std::env::temp_dir().join(format!("frico-user-marker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let owners = {
            let meta = fs::metadata(&dir).unwrap();
            (meta.uid(), meta.gid())
        };
        let marker = dir.join("boot-user-services");
        assert_eq!(read_flag(&marker, owners), Ok(false));
        assert_eq!(require_absent(&marker), Ok(()));
        fs::write(&marker, format!("{USER_SERVICES_POLICY}\n")).unwrap();
        fs::set_permissions(&marker, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_flag(&marker, owners), Ok(true));
        assert_eq!(require_absent(&marker), Err("user_payload_unexpected"));
        assert_eq!(
            read_flag(&marker, (owners.0 + 1, owners.1)),
            Err("user_services_input")
        );
        let swapped = dir.join("swapped");
        fs::write(&swapped, "foss-compose-services-v1\n").unwrap();
        fs::set_permissions(&swapped, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_flag(&swapped, owners), Err("user_services_input"));
        let payload = dir.join("payload");
        fs::write(&payload, vec![0u8; AGGREGATE_PAYLOAD_BYTES]).unwrap();
        fs::set_permissions(&payload, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(load_payload(&payload, owners), Err("user_payload_pin"));
        fs::set_permissions(&payload, Permissions::from_mode(0o440)).unwrap();
        assert_eq!(load_payload(&payload, owners), Err("user_payload_input"));
        fs::remove_dir_all(&dir).unwrap();
    }
}

// SPDX-License-Identifier: MIT
//! Pure bounded decoders for systemd, sysusers, glibc ld.so.cache, busctl,
//! procfs, and dynamic loader `--list` outputs.

use std::collections::{BTreeMap, BTreeSet};

use crate::Check;

pub const DBUS_UID: u32 = 81;
pub const DBUS_GID: u32 = 81;
pub const CACHE_REQUIRED_SONAMES: [&str; 3] =
    ["libc.so.6", "libmonado.so.25", "libhexagonrpc.so.0.5"];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnitProps {
    pub load: String,
    pub active: String,
    pub sub: String,
    pub result: String,
    pub exit_status: Option<u32>,
    pub main_pid: Option<u32>,
}

fn parse_unit_block(block: &str) -> Option<UnitProps> {
    let mut seen = BTreeSet::new();
    let mut props = UnitProps::default();
    for line in block.lines() {
        let (key, val) = line.split_once('=')?;
        if !seen.insert(key) {
            return None;
        }
        match key {
            "LoadState" => props.load = val.to_owned(),
            "ActiveState" => props.active = val.to_owned(),
            "SubState" => props.sub = val.to_owned(),
            "Result" => props.result = val.to_owned(),
            "ExecMainStatus" => props.exit_status = Some(val.parse::<u32>().ok()?),
            "MainPID" => props.main_pid = Some(val.parse::<u32>().ok()?),
            _ => return None,
        }
    }
    if !seen.contains("LoadState")
        || !seen.contains("ActiveState")
        || !seen.contains("SubState")
        || !seen.contains("Result")
    {
        return None;
    }
    Some(props)
}

pub fn parse_systemd_show_batch(bytes: &[u8], expected_units: usize) -> Option<Vec<UnitProps>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('\n')?;
    let blocks: Vec<&str> = trimmed.split("\n\n").collect();
    if blocks.len() != expected_units {
        return None;
    }
    blocks.into_iter().map(parse_unit_block).collect()
}

pub fn has_passwd_dbus(bytes: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut found = false;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 7 {
            return None;
        }
        if fields[0] == "dbus" {
            let uid: u32 = fields[2].parse().ok()?;
            let gid: u32 = fields[3].parse().ok()?;
            if found || uid != DBUS_UID || gid != DBUS_GID {
                return None;
            }
            found = true;
        }
    }
    Some(found)
}

pub fn has_group_dbus(bytes: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut found = false;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() != 4 {
            return None;
        }
        if fields[0] == "dbus" {
            let gid: u32 = fields[2].parse().ok()?;
            if found || gid != DBUS_GID {
                return None;
            }
            found = true;
        }
    }
    Some(found)
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let chunk: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(chunk))
}

fn c_string_at(bytes: &[u8], offset: usize) -> Option<&str> {
    let tail = bytes.get(offset..)?;
    let len = tail.iter().take(512).position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..len]).ok()
}

pub fn verify_glibc_ld_cache(bytes: &[u8], required_sonames: &[&str]) -> Check {
    const NEW_MAGIC: &[u8; 20] = b"glibc-ld.so.cache1.1";
    const OLD_MAGIC: &[u8; 11] = b"ld.so-1.7.0";
    const NEW_HEADER: usize = 48;
    const NEW_ENTRY: usize = 24;

    let base = if bytes.starts_with(NEW_MAGIC) {
        0
    } else if bytes.starts_with(OLD_MAGIC) && bytes.get(11) == Some(&0) {
        let old_nlibs = u32_le(bytes, 12).ok_or("svc_ldconfig_cache")? as usize;
        let end = 16usize
            .checked_add(old_nlibs.checked_mul(12).ok_or("svc_ldconfig_cache")?)
            .ok_or("svc_ldconfig_cache")?;
        let aligned = (end + 7) & !7;
        if !bytes
            .get(aligned..)
            .is_some_and(|tail| tail.starts_with(NEW_MAGIC))
        {
            return Err("svc_ldconfig_cache");
        }
        aligned
    } else {
        return Err("svc_ldconfig_cache");
    };

    let section = bytes.get(base..).ok_or("svc_ldconfig_cache")?;
    if section.len() < NEW_HEADER {
        return Err("svc_ldconfig_cache");
    }
    let nlibs = u32_le(section, 20).ok_or("svc_ldconfig_cache")? as usize;
    let len_strings = u32_le(section, 24).ok_or("svc_ldconfig_cache")? as usize;
    if nlibs == 0 || nlibs > 65536 || len_strings == 0 {
        return Err("svc_ldconfig_cache");
    }
    let entries_len = nlibs.checked_mul(NEW_ENTRY).ok_or("svc_ldconfig_cache")?;
    let strings_start = NEW_HEADER
        .checked_add(entries_len)
        .ok_or("svc_ldconfig_cache")?;
    let strings_end = strings_start
        .checked_add(len_strings)
        .ok_or("svc_ldconfig_cache")?;
    if strings_end > section.len() {
        return Err("svc_ldconfig_cache");
    }

    let mut matched = BTreeSet::new();
    for idx in 0..nlibs {
        let at = NEW_HEADER + idx * NEW_ENTRY;
        let key_off = u32_le(section, at + 4).ok_or("svc_ldconfig_cache")? as usize;
        let val_off = u32_le(section, at + 8).ok_or("svc_ldconfig_cache")? as usize;
        if key_off < strings_start || val_off < strings_start {
            return Err("svc_ldconfig_cache");
        }
        let key = c_string_at(section, key_off).ok_or("svc_ldconfig_cache")?;
        let val = c_string_at(section, val_off).ok_or("svc_ldconfig_cache")?;
        if required_sonames.contains(&key)
            && (val.starts_with("/usr/lib/") || val.starts_with("/lib/"))
        {
            matched.insert(key);
        }
    }
    if matched.len() != required_sonames.len() {
        return Err("svc_ldconfig_cache");
    }
    Ok(())
}

pub fn parse_busctl_list_names(bytes: &[u8]) -> Option<BTreeSet<String>> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let rest = text.strip_prefix("as ")?;
    let (count_str, mut tail) = rest.split_once(' ')?;
    let count: usize = count_str.parse().ok()?;
    if count == 0 || count > 4096 {
        return None;
    }
    let mut names = BTreeSet::new();
    for i in 0..count {
        tail = tail.strip_prefix('"')?;
        let end = tail.find('"')?;
        let name = &tail[..end];
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_control() || b == b'\\' || b == b' ')
        {
            return None;
        }
        names.insert(name.to_owned());
        tail = &tail[end + 1..];
        if i + 1 < count {
            tail = tail.strip_prefix(' ')?;
        }
    }
    if !tail.is_empty() {
        return None;
    }
    Some(names)
}

pub fn parse_busctl_u32(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let num = text.strip_prefix("u ")?;
    let parsed: u32 = num.parse().ok()?;
    (parsed.to_string() == num).then_some(parsed)
}

pub fn parse_busctl_arch(bytes: &[u8]) -> Check {
    (bytes == b"v s \"arm64\"\n")
        .then_some(())
        .ok_or("svc_systemd1_arch")
}

pub fn parse_busctl_bool(bytes: &[u8]) -> Check {
    matches!(bytes, b"v b true\n" | b"v b false\n")
        .then_some(())
        .ok_or("svc_login1_idle")
}

pub fn parse_proc_ppid(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?;
    let after = text.rsplit_once(") ")?.1;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

pub fn parse_proc_status_uid_gid(bytes: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut uid = None;
    let mut gid = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let vals: Vec<u32> = rest
                .split_whitespace()
                .map(|s| s.parse::<u32>().ok())
                .collect::<Option<Vec<_>>>()?;
            if vals.len() != 4 || vals.iter().any(|&v| v != vals[0]) {
                return None;
            }
            uid = Some(vals[0]);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let vals: Vec<u32> = rest
                .split_whitespace()
                .map(|s| s.parse::<u32>().ok())
                .collect::<Option<Vec<_>>>()?;
            if vals.len() != 4 || vals.iter().any(|&v| v != vals[0]) {
                return None;
            }
            gid = Some(vals[0]);
        }
    }
    Some((uid?, gid?))
}

fn is_hex_addr(token: &str) -> bool {
    let Some(inner) = token.strip_prefix("(0x").and_then(|s| s.strip_suffix(')')) else {
        return false;
    };
    (1..=16).contains(&inner.len())
        && inner
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn verify_ld_list_output(stdout: &[u8], stderr: &[u8], required_sonames: &[&str]) -> Check {
    if !stderr.is_empty() {
        return Err("svc_target_loader");
    }
    let text = std::str::from_utf8(stdout).map_err(|_| "svc_target_loader")?;
    let mut resolved = BTreeMap::<&str, &str>::new();
    let mut lines = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        if line.contains("not found") {
            return Err("svc_target_loader");
        }
        if lines == 1
            && let Some(addr) = raw.strip_prefix("\t ")
            && is_hex_addr(addr)
        {
            continue;
        }
        if let Some((left, right)) = line.split_once(" => ") {
            let mut parts = right.split_whitespace();
            let path = parts.next().ok_or("svc_target_loader")?;
            let addr = parts.next().ok_or("svc_target_loader")?;
            if parts.next().is_some()
                || !is_hex_addr(addr)
                || !(path.starts_with("/usr/lib/") || path.starts_with("/lib/"))
            {
                return Err("svc_target_loader");
            }
            resolved.insert(left.trim(), path);
        } else {
            let mut parts = line.split_whitespace();
            let token = parts.next().ok_or("svc_target_loader")?;
            let addr = parts.next().ok_or("svc_target_loader")?;
            if parts.next().is_some()
                || !is_hex_addr(addr)
                || !matches!(
                    token,
                    "linux-vdso.so.1"
                        | "/lib/ld-linux-aarch64.so.1"
                        | "/usr/lib/ld-linux-aarch64.so.1"
                )
            {
                return Err("svc_target_loader");
            }
        }
    }
    if lines == 0 || resolved.is_empty() {
        return Err("svc_target_loader");
    }
    for &soname in required_sonames {
        if !resolved.contains_key(soname) {
            return Err("svc_target_loader");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SERVICES_POLICY, digest, read_services_flag, services_digest};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "frico-compose-boot-svc-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn build_glibc_cache(entries: &[(&str, &str)], compat_prefix: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if compat_prefix {
            out.extend_from_slice(b"ld.so-1.7.0\0");
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 12]);
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
        }
        let header_size = 48usize;
        let entry_size = 24usize;
        let strings_start = header_size + entries.len() * entry_size;
        let mut strings = Vec::new();
        let mut pairs = Vec::new();
        for &(k, v) in entries {
            let k_off = strings_start + strings.len();
            strings.extend_from_slice(k.as_bytes());
            strings.push(0);
            let v_off = strings_start + strings.len();
            strings.extend_from_slice(v.as_bytes());
            strings.push(0);
            pairs.push((k_off as u32, v_off as u32));
        }
        out.extend_from_slice(b"glibc-ld.so.cache1.1");
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&[0u8; 20]);
        for (k_off, v_off) in pairs {
            out.extend_from_slice(&0x303u32.to_le_bytes());
            out.extend_from_slice(&k_off.to_le_bytes());
            out.extend_from_slice(&v_off.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn services_digest_matches_exact_nine_line_contract() {
        let ctx = "b".repeat(64);
        let expected = digest(
            format!(
                "foss-compose-services-v1\n{ctx}\nsysusers\nldconfig\ndbus-broker\nlogind\nsystemd1-architecture\nlogin1-idle-hint\ntarget-loader\n"
            )
            .as_bytes(),
        );
        assert_eq!(services_digest(&ctx), expected);
        assert_ne!(services_digest(&ctx), services_digest(&"c".repeat(64)));
    }

    #[test]
    fn boot_services_flag_enforces_exact_mode_owner_and_content() {
        let dir = TempDir::new("flag");
        // SAFETY: geteuid and getegid have no pointer arguments.
        let owners = unsafe { (libc::geteuid(), libc::getegid()) };
        let path = dir.0.join("boot-services");
        assert_eq!(read_services_flag(&path, owners), Ok(false));

        fs::write(&path, format!("{SERVICES_POLICY}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read_services_flag(&path, owners), Ok(true));

        assert_eq!(
            read_services_flag(&path, (owners.0.wrapping_add(1), owners.1)),
            Err("services_input")
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_services_flag(&path, owners), Err("services_input"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_services_flag(&path, owners), Err("services_input"));

        for bad in [
            "foss-compose-services-v1",
            "foss-compose-services-v1 \n",
            "foss-compose-services-v2\n",
            "",
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&path, bad).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            assert_eq!(read_services_flag(&path, owners), Err("services_input"));
        }

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&path).unwrap();
        symlink("target", &path).unwrap();
        assert_eq!(read_services_flag(&path, owners), Err("services_input"));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(read_services_flag(&path, owners), Err("services_input"));

        if owners.0 != 0 {
            let locked = dir.0.join("locked");
            fs::create_dir(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let outcome = read_services_flag(&locked.join("boot-services"), owners);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(outcome, Err("services_input"));
        }
    }

    #[test]
    fn systemd_show_batch_and_passwd_decoders_fail_closed() {
        let raw = concat!(
            "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\nMainPID=0\n\n",
            "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nMainPID=42\n",
        );
        let parsed = parse_systemd_show_batch(raw.as_bytes(), 2).unwrap();
        assert_eq!(parsed[0].sub, "exited");
        assert_eq!(parsed[0].exit_status, Some(0));
        assert_eq!(parsed[1].main_pid, Some(42));
        assert!(parse_systemd_show_batch(raw.as_bytes(), 1).is_none());
        assert!(parse_systemd_show_batch(raw.trim_end().as_bytes(), 2).is_none());
        assert!(parse_systemd_show_batch(b"LoadState=loaded\nLoadState=loaded\n", 1).is_none());
        assert!(parse_systemd_show_batch(b"Unknown=1\n", 1).is_none());

        let passwd =
            b"root:x:0:0::/root:/bin/bash\ndbus:x:81:81:System Message Bus:/:/usr/bin/nologin\n";
        assert_eq!(has_passwd_dbus(passwd), Some(true));
        assert_eq!(
            has_passwd_dbus(b"root:x:0:0::/root:/bin/bash\n"),
            Some(false)
        );
        assert_eq!(
            has_passwd_dbus(b"dbus:x:82:81:wrong:/:/usr/bin/nologin\n"),
            None
        );
        assert_eq!(has_passwd_dbus(b"malformed\n"), None);
        assert_eq!(has_group_dbus(b"root:x:0:root\ndbus:x:81:\n"), Some(true));
        assert_eq!(has_group_dbus(b"root:x:0:root\n"), Some(false));
        assert_eq!(has_group_dbus(b"dbus:x:99:\n"), None);
    }

    #[test]
    fn glibc_ld_cache_decoder_validates_new_and_compat_formats() {
        let entries = [
            ("libc.so.6", "/usr/lib/libc.so.6"),
            ("libmonado.so.25", "/usr/lib/libmonado.so.25"),
            ("libhexagonrpc.so.0.5", "/usr/lib/libhexagonrpc.so.0.5"),
        ];
        for compat in [false, true] {
            let cache = build_glibc_cache(&entries, compat);
            assert_eq!(
                verify_glibc_ld_cache(&cache, &CACHE_REQUIRED_SONAMES),
                Ok(())
            );
        }
        let missing = build_glibc_cache(&entries[..2], false);
        assert_eq!(
            verify_glibc_ld_cache(&missing, &CACHE_REQUIRED_SONAMES),
            Err("svc_ldconfig_cache")
        );
        let bad_dir = build_glibc_cache(
            &[
                ("libc.so.6", "/usr/lib/libc.so.6"),
                ("libmonado.so.25", "/tmp/libmonado.so.25"),
                ("libhexagonrpc.so.0.5", "/usr/lib/libhexagonrpc.so.0.5"),
            ],
            false,
        );
        assert_eq!(
            verify_glibc_ld_cache(&bad_dir, &CACHE_REQUIRED_SONAMES),
            Err("svc_ldconfig_cache")
        );
        assert_eq!(
            verify_glibc_ld_cache(b"not-a-cache", &CACHE_REQUIRED_SONAMES),
            Err("svc_ldconfig_cache")
        );
        let truncated = build_glibc_cache(&entries, false);
        assert_eq!(
            verify_glibc_ld_cache(&truncated[..40], &CACHE_REQUIRED_SONAMES),
            Err("svc_ldconfig_cache")
        );
    }

    #[test]
    fn busctl_and_proc_decoders_enforce_strict_types() {
        let names = parse_busctl_list_names(
            b"as 4 \"org.freedesktop.DBus\" \":1.0\" \"org.freedesktop.systemd1\" \"org.freedesktop.login1\"\n",
        )
        .unwrap();
        assert!(names.contains("org.freedesktop.systemd1"));
        assert!(names.contains("org.freedesktop.login1"));
        assert!(parse_busctl_list_names(b"as 2 \"only.one\"\n").is_none());
        assert!(parse_busctl_list_names(b"as 0 \n").is_none());
        assert!(parse_busctl_list_names(b"s \"wrong\"\n").is_none());

        assert_eq!(parse_busctl_u32(b"u 1\n"), Some(1));
        assert_eq!(parse_busctl_u32(b"u 001\n"), None);
        assert_eq!(parse_busctl_u32(b"i 1\n"), None);

        assert_eq!(parse_busctl_arch(b"v s \"arm64\"\n"), Ok(()));
        assert_eq!(
            parse_busctl_arch(b"v s \"x86-64\"\n"),
            Err("svc_systemd1_arch")
        );
        assert_eq!(parse_busctl_arch(b"v u 183\n"), Err("svc_systemd1_arch"));

        assert_eq!(parse_busctl_bool(b"v b true\n"), Ok(()));
        assert_eq!(parse_busctl_bool(b"v b false\n"), Ok(()));
        assert_eq!(
            parse_busctl_bool(b"v s \"false\"\n"),
            Err("svc_login1_idle")
        );

        assert_eq!(
            parse_proc_ppid(b"782 (dbus-broker) S 781 781 0\n"),
            Some(781)
        );
        assert_eq!(
            parse_proc_ppid(b"782 (a (weird) name) S 781 781 0\n"),
            Some(781)
        );
        assert_eq!(
            parse_proc_status_uid_gid(
                b"Name:\tdbus-broker\nUid:\t81\t81\t81\t81\nGid:\t81\t81\t81\t81\n"
            ),
            Some((81, 81))
        );
        assert_eq!(
            parse_proc_status_uid_gid(b"Uid:\t0\t81\t81\t81\nGid:\t81\t81\t81\t81\n"),
            None
        );
    }

    #[test]
    fn ld_list_decoder_rejects_missing_stderr_and_untrusted_paths() {
        let good = concat!(
            "\tlinux-vdso.so.1 (0x0000ffff80000000)\n",
            "\tlibhexagonrpc.so.0.5 => /usr/lib/libhexagonrpc.so.0.5 (0x0000ffff7f000000)\n",
            "\tlibc.so.6 => /usr/lib/libc.so.6 (0x0000ffff7e000000)\n",
            "\t/lib/ld-linux-aarch64.so.1 => /usr/lib/ld-linux-aarch64.so.1 (0x0000ffff7d000000)\n",
        );
        assert_eq!(
            verify_ld_list_output(good.as_bytes(), b"", &["libhexagonrpc.so.0.5", "libc.so.6"]),
            Ok(())
        );
        assert_eq!(
            verify_ld_list_output(
                good.as_bytes(),
                b"undefined symbol: foo\n",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Err("svc_target_loader")
        );
        let missing =
            "\tlibhexagonrpc.so.0.5 => not found\n\tlibc.so.6 => /usr/lib/libc.so.6 (0x1)\n";
        assert_eq!(
            verify_ld_list_output(
                missing.as_bytes(),
                b"",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Err("svc_target_loader")
        );
        let untrusted = good.replace("/usr/lib/libhexagonrpc.so.0.5", "/tmp/libhexagonrpc.so.0.5");
        assert_eq!(
            verify_ld_list_output(
                untrusted.as_bytes(),
                b"",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Err("svc_target_loader")
        );
        assert_eq!(
            verify_ld_list_output(good.as_bytes(), b"", &["libvulkan.so.1"]),
            Err("svc_target_loader")
        );
        let leading_self = format!("\t (0x0000ec2919060000)\n{good}");
        assert_eq!(
            verify_ld_list_output(
                leading_self.as_bytes(),
                b"",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Ok(())
        );
        let duplicate_self = format!("\t (0x0000ec2919060000)\n\t (0x0000ec2919070000)\n{good}");
        assert_eq!(
            verify_ld_list_output(
                duplicate_self.as_bytes(),
                b"",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Err("svc_target_loader")
        );
        let trailing_self = format!("{good}\t (0x0000ec2919060000)\n");
        assert_eq!(
            verify_ld_list_output(
                trailing_self.as_bytes(),
                b"",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Err("svc_target_loader")
        );
        let bad_prefix_self = format!(" (0x0000ec2919060000)\n{good}");
        assert_eq!(
            verify_ld_list_output(
                bad_prefix_self.as_bytes(),
                b"",
                &["libhexagonrpc.so.0.5", "libc.so.6"]
            ),
            Err("svc_target_loader")
        );
        assert_eq!(
            verify_ld_list_output(b"\t (0x0000ec2919060000)\n", b"", &[]),
            Err("svc_target_loader")
        );
    }
}

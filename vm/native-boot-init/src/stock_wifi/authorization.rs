// SPDX-License-Identifier: MIT
//! Stock policy only. The system probe launches one child without a login session.
use super::{
    Check, Command, CommandExt, Daemon, Duration, Instant, Owner, SYSTEMCTL, Stdio, Write, fs,
    installed, owner, read, run_command,
};
use crate::stock_user::{live_session, system::parse_proc_status_uid_gid};
use compose_boot_init::bounded_read;
use std::os::unix::fs::MetadataExt;

const AUTHORITY: Daemon = Daemon {
    unit: "polkit.service",
    name: "org.freedesktop.PolicyKit1",
    exe: "/usr/lib/polkit-1/polkitd",
    sha: "db7a16cde400141ca12bb397eae03bf51daa0cb4a670e9616b02e3adf3d4fd3d",
    unit_sha: "33a1ec8e16691b76e71e023f7b1d4ac8a995e95a0e88d39ba920dd586bcf8cd0",
};

fn directory(path: &str, mode: u32, gid: u32, expected: &[&str]) -> Check {
    let m = fs::symlink_metadata(path).map_err(|_| "authority_directory")?;
    if !m.is_dir() || (m.uid(), m.gid(), m.mode() & 0o7777) != (0, gid, mode) {
        return Err("authority_directory_mode");
    }
    let mut count = 0;
    for item in fs::read_dir(path).map_err(|_| "authority_inventory")? {
        let name = item.map_err(|_| "authority_entry")?.file_name();
        if !expected.iter().any(|&n| name == n) {
            return Err("unexpected_policy");
        }
        count += 1;
    }
    (count == expected.len())
        .then_some(())
        .ok_or("missing_policy")
}

fn policy() -> Check {
    directory(
        "/usr/share/polkit-1/actions",
        0o755,
        0,
        &[
            "org.freedesktop.NetworkManager.policy",
            "org.freedesktop.policykit.policy",
        ],
    )?;
    directory("/etc/polkit-1/rules.d", 0o750, 102, &[])?;
    directory(
        "/usr/share/polkit-1/rules.d",
        0o755,
        0,
        &["50-default.rules"],
    )?;
    for (path, sha) in [
        (AUTHORITY.exe, AUTHORITY.sha),
        ("/usr/lib/systemd/system/polkit.service", AUTHORITY.unit_sha),
        (
            "/usr/share/polkit-1/actions/org.freedesktop.NetworkManager.policy",
            "1bda64ee7da820662e709339eb7a62964a0982d19630fe79e33ae732c5ec1418",
        ),
        (
            "/usr/share/polkit-1/actions/org.freedesktop.policykit.policy",
            "ef8d3dbd10c0c6223239bcdab57700444e0904f6368a8df41abbbcdf11c3caad",
        ),
        (
            "/usr/share/polkit-1/rules.d/50-default.rules",
            "4192b104907809623aa7ca4c58e1527da19710bae6278abe96f88d9f2d6430e9",
        ),
        (
            "/usr/share/dbus-1/system.d/org.freedesktop.PolicyKit1.conf",
            "28067ad27702251ba38d9794738cb81e18ce2151d26b3d103a33b4107c2f9877",
        ),
        (
            "/usr/lib/tmpfiles.d/polkit-tmpfiles.conf",
            "2b53053611d7624fc77dcda534c04f2a2746362812a905e0cb4a9d5dfa31df46",
        ),
        (
            "/usr/lib/sysusers.d/polkit.conf",
            "990598ced9ee7664c87724b71e1c3a8ec8fd702fc321a03dcd3efdb4e95134c8",
        ),
    ] {
        installed(path, sha)?;
        let m = fs::symlink_metadata(path).map_err(|_| "authority_metadata")?;
        let mode = if path == AUTHORITY.exe { 0o755 } else { 0o644 };
        if (m.uid(), m.gid(), m.mode() & 0o7777) != (0, 0, mode) {
            return Err("authority_file_mode");
        }
    }
    Ok(())
}

fn daemon(out: &mut impl Write) -> Check<Owner> {
    let pk = owner(&AUTHORITY, out)?;
    let status =
        bounded_read(&format!("/proc/{}/status", pk.pid), 65536).map_err(|_| "authority_status")?;
    if parse_proc_status_uid_gid(&status) != Some((102, 102)) {
        return Err("authority_credentials");
    }
    Ok(pk)
}

pub(super) fn verify(nm: &Owner, out: &mut impl Write) -> Check {
    policy()?;
    read(
        SYSTEMCTL,
        &["--no-ask-password", "start", AUTHORITY.unit],
        "authority_start",
    )?;
    let pk = daemon(out)?;
    let (manager, launcher, broker) = live_session()?;
    let mut cmd = Command::new("/run/wifi-authorization");
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .uid(1000)
        .gid(1000);
    let reply = run_command(cmd, Instant::now() + Duration::from_secs(18), 256)
        .map_err(|_| "authority_child")?;
    if reply.code != 0 || !reply.stderr.is_empty() {
        return Err("authority_query");
    }
    let text = std::str::from_utf8(&reply.stdout)
        .ok()
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or("authority_reply")?;
    let fields: Vec<_> = text.split(' ').collect();
    if fields.len() != 10
        || fields[2] != nm.unique
        || fields[3] != pk.unique
        || fields[4..] != ["1000", "no-session", "no-seat", "auth", "auth", "auth"]
        || fields[0] != reply.pid.to_string()
        || !fields[1].starts_with(":1.")
        || fields[1][3..].parse::<u32>().is_err()
    {
        return Err("authority_reply");
    }
    policy()?;
    if daemon(out)? != pk || live_session()? != (manager, launcher, broker) {
        return Err("authority_changed");
    }
    writeln!(
        out,
        "FRICO_NATIVE_AUTHORIZATION_WITNESS={text} {} 102 102 {manager} {launcher} {broker}",
        pk.pid
    )
    .map_err(|_| "authority_output")
}

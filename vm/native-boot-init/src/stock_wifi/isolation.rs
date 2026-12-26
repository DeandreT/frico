// SPDX-License-Identifier: MIT
//! Mirror compose-boot-init's private mounts.rs guard for the pinned kernel.
//! Never bring a link up or down. Count unknown entries without printing names.
use compose_boot_init::{Check, bounded_read_path, only_directories, open_regular};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

fn virtual_link(sys: &Path, name: &str) -> Check<PathBuf> {
    let rel = format!("devices/virtual/net/{name}");
    let link = sys.join("class/net").join(name);
    let dir = sys.join(&rel);
    if !only_directories(sys, &rel)
        || fs::read_link(&link).ok() != Some(Path::new("../..").join(&rel))
        || fs::canonicalize(link).map_err(|_| "wifi_link")?
            != fs::canonicalize(sys).map_err(|_| "wifi_link")?.join(rel)
    {
        return Err("wifi_link");
    }
    if !fs::symlink_metadata(dir.join("device")).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Err("wifi_device_backing");
    }
    Ok(dir)
}

fn attr(dir: &Path, name: &str, expected: &[u8], fail: &'static str) -> Check {
    (bounded_read_path(&dir.join(name), 16).ok().as_deref() == Some(expected))
        .then_some(())
        .ok_or(fail)
}

fn inactive(mut reader: impl Read) -> Check {
    let mut data = Vec::new();
    match reader.by_ref().take(17).read_to_end(&mut data) {
        // carrier_show returns EINVAL for a down link. Never accept an open error.
        Err(e) if data.is_empty() && e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        Ok(_) if data == b"0\n" => Ok(()),
        _ => Err("wifi_teql_carrier"),
    }
}

fn inert(sys: &Path) -> Check {
    let dir = virtual_link(sys, "teql0")?;
    attr(&dir, "type", b"65535\n", "wifi_teql_type")?;
    // Pinned sch_teql: exactly IFF_NOARP, no active, peer or unknown bits.
    attr(&dir, "flags", b"0x80\n", "wifi_teql_flags")?;
    attr(&dir, "operstate", b"down\n", "wifi_teql_state")?;
    attr(&dir, "addr_len", b"0\n", "wifi_teql_address")?;
    attr(&dir, "carrier_up_count", b"0\n", "wifi_teql_history")?;
    inactive(open_regular(dir.join("carrier")).map_err(|_| "wifi_teql_carrier_open")?)
}

fn entries(
    sys: &Path,
    rel: &str,
    fail: &'static str,
    mut visit: impl FnMut(&std::ffi::OsStr),
) -> Check<usize> {
    if !only_directories(sys, rel) {
        return Err(fail);
    }
    let mut count = 0;
    for entry in fs::read_dir(sys.join(rel)).map_err(|_| fail)? {
        if count == 64 {
            return Err(fail);
        }
        visit(&entry.map_err(|_| fail)?.file_name());
        count += 1;
    }
    Ok(count)
}

pub(super) fn check(sys: &Path, phase: &str, out: &mut impl Write) -> Check<bool> {
    let (mut lo, mut teql) = (false, false);
    let net = entries(sys, "class/net", "wifi_net_read", |name| {
        lo |= name == "lo";
        teql |= name == "teql0";
    });
    let phys = entries(sys, "class/ieee80211", "wifi_phy_read", |_| {});
    let result = (|| {
        let count = net?;
        if phys? != 0 {
            return Err("wifi_phy_present");
        }
        if !lo {
            return Err("wifi_missing_lo");
        }
        if count != 1 + usize::from(teql) {
            return Err("wifi_extra_interface");
        }
        let dir = virtual_link(sys, "lo")?;
        attr(&dir, "type", b"772\n", "wifi_lo_type")?;
        // IFF_UP | IFF_LOOPBACK as exposed by net-sysfs.
        attr(&dir, "flags", b"0x9\n", "wifi_lo_flags")?;
        if teql {
            inert(sys)?;
        }
        Ok(teql)
    })();
    writeln!(
        out,
        "wifi diagnostic {phase}: interfaces={net:?} lo={lo} teql0={teql} phys={phys:?} guard={}",
        result.err().unwrap_or("ok")
    )
    .map_err(|_| "wifi_output")?;
    result
}

// GetDevices can omit an unsupported virtual link. If NM exposes it, accept
// only NM_DEVICE_TYPE_GENERIC (14), NM_DEVICE_STATE_UNMANAGED (10), no active
// connection, and independent evidence for the same inert kernel interface.
pub(super) fn nm_devices(
    list: &str,
    teql: bool,
    out: &mut impl Write,
    mut get: impl FnMut(&str, &str) -> Check<String>,
) -> Check {
    const FAIL: &str = "wifi_devices";
    let mut fields = list.strip_suffix('\n').ok_or(FAIL)?.split(' ');
    if fields.next() != Some("ao") {
        return Err(FAIL);
    }
    let count = fields
        .next()
        .and_then(|n| n.parse::<usize>().ok())
        .ok_or(FAIL)?;
    writeln!(out, "wifi diagnostic NM: devices={count}").map_err(|_| "wifi_output")?;
    if count > 2 {
        return Err(FAIL);
    }
    let (mut seen_lo, mut seen_teql) = (false, false);
    let mut previous = None;
    for _ in 0..count {
        let path = fields
            .next()
            .and_then(|p| p.strip_prefix('"'))
            .and_then(|p| p.strip_suffix('"'))
            .ok_or(FAIL)?;
        if previous == Some(path)
            || path
                .strip_prefix("/org/freedesktop/NetworkManager/Devices/")
                .and_then(|n| n.parse::<u32>().ok())
                .is_none()
        {
            return Err(FAIL);
        }
        previous = Some(path);
        let name = get(path, "Interface")?;
        let kind = get(path, "DeviceType")?;
        let label = match name.as_str() {
            "s \"lo\"\n" => "lo",
            "s \"teql0\"\n" => "teql0",
            _ => "other",
        };
        let code = kind
            .strip_prefix("u ")
            .and_then(|n| n.strip_suffix('\n'))
            .and_then(|n| n.parse::<u32>().ok());
        writeln!(out, "wifi diagnostic NM: interface={label} type={code:?}")
            .map_err(|_| "wifi_output")?;
        match (label, kind.as_str()) {
            ("lo", "u 32\n") if !seen_lo => seen_lo = true,
            ("teql0", "u 14\n") if teql && !seen_teql => {
                if get(path, "Managed")? != "b false\n"
                    || get(path, "State")? != "u 10\n"
                    || get(path, "ActiveConnection")? != "o \"/\"\n"
                {
                    return Err("wifi_teql_managed");
                }
                seen_teql = true;
            }
            _ => return Err(FAIL),
        }
    }
    fields.next().is_none().then_some(()).ok_or(FAIL)
}

#[cfg(test)]
mod tests;

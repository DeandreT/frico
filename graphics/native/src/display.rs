// SPDX-License-Identifier: MIT

use crate::{
    abi::*,
    policy::{is_drm_msm_driver, refresh},
    put, text,
};
use std::{
    ffi::{OsStr, c_char},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

fn describe(error: io::Error) -> String {
    let message = error.to_string();
    message
        .split(" (os error ")
        .next()
        .unwrap_or(&message)
        .to_owned()
}

fn trim(line: &str) -> &str {
    line.trim_matches([' ', '\t', '\r', '\n'])
}

fn lines(path: &Path, max: u64) -> io::Result<impl Iterator<Item = String>> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut chunk = Vec::with_capacity(max as usize);
    Ok(std::iter::from_fn(move || {
        chunk.clear();
        let n = (&mut reader).take(max).read_until(b'\n', &mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        let end = chunk
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(chunk.len());
        Some(String::from_utf8_lossy(&chunk[..end]).into_owned())
    }))
}

fn connector_type(name: &str) -> u32 {
    if name.contains("-DSI-") || name.starts_with("DSI") {
        FRICO_DRM_CONNECTOR_TYPE_DSI
    } else {
        0
    }
}

// Text descriptors accept the same numeric prefixes as sscanf/strtoul.
fn number(input: &str) -> Option<(u32, &str)> {
    let input = input.trim_start();
    let (digits, negative) = if let Some(s) = input.strip_prefix('-') {
        (s, true)
    } else {
        (input.strip_prefix('+').unwrap_or(input), false)
    };
    let end = digits.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    let n = digits[..end].parse::<u64>().unwrap_or(u64::MAX) as u32;
    Some((if negative { n.wrapping_neg() } else { n }, &digits[end..]))
}

fn numbers<const N: usize>(mut input: &str, delimiter: char) -> Option<[u32; N]> {
    let mut values = [0; N];
    for (i, value) in values.iter_mut().enumerate() {
        let (n, rest) = number(input)?;
        *value = n;
        if i + 1 < N {
            input = rest.strip_prefix(delimiter)?;
        }
    }
    Some(values)
}

fn sysfs_mode(line: &str) -> Option<FricoDisplayMode> {
    let input = if matches!(line.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic()) {
        &line[2..]
    } else {
        line
    };
    let (w, rest) = number(input)?;
    let (h, rest) = number(rest.strip_prefix(['x', 'X'])?)?;
    if !(1..=65535).contains(&w) || !(1..=65535).contains(&h) {
        return None;
    }
    let rest = rest.strip_prefix(['p', 'i']).unwrap_or(rest);
    let rest = rest.strip_prefix(['@', '-']).unwrap_or(rest);
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'-' | b'+'))
        .count();
    let mhz = rest
        .get(..end)
        .filter(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|hz| *hz > 1.0 && *hz < 1000.0)
        .map_or(0, |hz| (hz * 1000.0 + 0.5) as u32);
    let mut mode = FricoDisplayMode {
        hdisplay: w,
        vdisplay: h,
        refresh_mhz: mhz,
        ..Default::default()
    };
    put(&mut mode.name, line);
    Some(mode)
}

fn split_connector(name: &str) -> Option<(&str, &str)> {
    let (card, rest) = name.split_once('-')?;
    let digits = card.strip_prefix("card")?;
    if card.len() < 64
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !rest.is_empty()
    {
        Some((card, rest))
    } else {
        None
    }
}

fn read_uevent_driver(card: &str, path: &Path) -> Result<Option<String>, String> {
    let entries = match lines(path, 255) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot read DRM sysfs uevent for '{card}': {}",
                describe(e)
            ));
        }
    };
    let mut found: Option<String> = None;
    for line in entries.take(256) {
        let Some(value) = trim(&line)
            .strip_prefix("DRIVER=")
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if let Some(prev) = &found {
            if prev != value {
                return Err(format!(
                    "conflicting DRIVER entries in DRM sysfs uevent for '{card}': '{prev}' vs '{value}'"
                ));
            }
        } else {
            found = Some(value.to_owned());
        }
    }
    Ok(found)
}

fn read_driver_symlink(card: &str, path: &Path) -> Result<Option<String>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot inspect DRM sysfs driver link for '{card}': {}",
                describe(e)
            ));
        }
    };
    if !meta.file_type().is_symlink() {
        return Err(format!("DRM sysfs '{card}/device/driver' is not a symlink"));
    }
    let target = fs::read_link(path).map_err(|e| {
        format!(
            "cannot read DRM sysfs driver symlink for '{card}': {}",
            describe(e)
        )
    })?;
    let name = target
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("invalid DRM sysfs driver symlink target for '{card}'"))?;
    Ok(Some(name.to_owned()))
}

fn read_sysfs_card_driver(
    root: &Path,
    connector_path: &Path,
    connector_name: &str,
    card: &str,
) -> Result<Option<String>, String> {
    let canon_conn = fs::canonicalize(connector_path).map_err(|e| {
        format!(
            "cannot resolve DRM sysfs connector '{connector_name}': {}",
            describe(e)
        )
    })?;
    if canon_conn.file_name() != Some(OsStr::new(connector_name)) {
        return Err(format!(
            "DRM sysfs connector '{connector_name}' resolves to a different connector"
        ));
    }
    let card_path = root.join(card);
    let canon_card = match fs::symlink_metadata(&card_path) {
        Ok(_) => {
            let resolved = fs::canonicalize(&card_path)
                .map_err(|e| format!("cannot resolve DRM sysfs card '{card}': {}", describe(e)))?;
            if resolved.file_name() != Some(OsStr::new(card)) {
                return Err(format!(
                    "DRM sysfs card '{card}' resolves to a different card"
                ));
            }
            Some(resolved)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(format!(
                "cannot inspect DRM sysfs card '{card}': {}",
                describe(e)
            ));
        }
    };
    let conn_device = connector_path.join("device");
    if fs::symlink_metadata(&conn_device).is_ok() {
        let same_card = fs::canonicalize(&conn_device)
            .ok()
            .zip(canon_card.as_ref())
            .is_some_and(|(target, expected)| &target == expected);
        if !same_card {
            return Err(format!(
                "DRM sysfs connector '{connector_name}' does not belong to '{card}'"
            ));
        }
    }
    let device = card_path.join("device");
    match fs::symlink_metadata(&device) {
        Ok(_) => {
            if !device.is_dir() {
                return Err(format!(
                    "DRM sysfs '{card}/device' is not a readable directory"
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "cannot inspect DRM sysfs '{card}/device': {}",
                describe(e)
            ));
        }
    }
    let uevent = read_uevent_driver(card, &device.join("uevent"))?;
    let symlink = read_driver_symlink(card, &device.join("driver"))?;
    match (uevent, symlink) {
        (Some(u), Some(s)) if u != s => Err(format!(
            "conflicting DRM sysfs driver for '{card}': uevent DRIVER='{u}' vs driver symlink '{s}'"
        )),
        (Some(u), _) => Ok(Some(u)),
        (None, Some(s)) => Ok(Some(s)),
        (None, None) => Ok(None),
    }
}

struct SysfsCandidate {
    path: PathBuf,
    name: String,
    is_dsi: bool,
    driver: Result<Option<String>, String>,
}

pub fn sysfs(path: &Path, out: &mut FricoDisplayModeList) -> Result<(), String> {
    *out = FricoDisplayModeList::default();
    put(&mut out.source, "drm_sysfs");
    let entries = fs::read_dir(path).map_err(|e| {
        format!(
            "cannot open DRM sysfs dir '{}': {}",
            path.display(),
            describe(e)
        )
    })?;
    let mut candidates = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let raw_name = entry.file_name();
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        let Some((card, rest)) = split_connector(name) else {
            continue;
        };
        let entry_path = entry.path();
        if !entry_path.join("status").exists() {
            continue;
        }
        let driver = read_sysfs_card_driver(path, &entry_path, name, card);
        candidates.push(SysfsCandidate {
            path: entry_path,
            name: name.to_owned(),
            is_dsi: rest.starts_with("DSI-"),
            driver,
        });
    }
    let chosen = candidates
        .into_iter()
        .min_by(|a, b| {
            fn key(c: &SysfsCandidate) -> (bool, bool, bool, bool, bool, &str) {
                let is_msm = matches!(
                    &c.driver,
                    Ok(Some(d)) if is_drm_msm_driver("drm_sysfs", d)
                );
                let is_err = c.driver.is_err();
                (
                    !(is_msm && c.is_dsi),
                    !(is_err && c.is_dsi),
                    !is_msm,
                    !c.is_dsi,
                    !is_err,
                    c.name.as_str(),
                )
            }
            key(a).cmp(&key(b))
        })
        .ok_or_else(|| format!("no DRM connector entries found under '{}'", path.display()))?;
    put(&mut out.connector_name, &chosen.name);
    out.connector_type = connector_type(&chosen.name);
    if let Some(driver) = chosen.driver? {
        put(&mut out.driver_name, &driver);
    }
    if let Ok(mut lines) = lines(&chosen.path.join("status"), 255) {
        if let Some(line) = lines.next() {
            put(&mut out.connection_status, trim(&line));
        }
    }
    if let Ok(lines) = lines(&chosen.path.join("modes"), 255) {
        for (i, mut mode) in lines
            .filter_map(|line| sysfs_mode(trim(&line)))
            .take(out.modes.len())
            .enumerate()
        {
            mode.preferred = i == 0;
            out.modes[i] = mode;
            out.mode_count += 1;
        }
    }
    out.populated = true;
    Ok(())
}

fn descriptor(line: &str) -> Option<FricoDisplayMode> {
    let mut mode = FricoDisplayMode::default();
    let (mut got_h, mut got_v) = (false, false);
    for token in line.split([' ', '\t']) {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "name" => put(&mut mode.name, value),
            "clock_khz" => mode.clock_khz = number(value).map_or(0, |(n, _)| n),
            "h" => {
                if let Some([display, start, end, total]) = numbers(value, ',') {
                    (mode.hdisplay, mode.hsync_start, mode.hsync_end, mode.htotal) =
                        (display, start, end, total);
                    got_h = true;
                }
            }
            "v" => {
                if let Some([display, start, end, total]) = numbers(value, ',') {
                    (mode.vdisplay, mode.vsync_start, mode.vsync_end, mode.vtotal) =
                        (display, start, end, total);
                    got_v = true;
                }
            }
            "size" => {
                if let Some([w, h]) = numbers(value, 'x') {
                    (mode.hdisplay, mode.vdisplay) = (w, h);
                }
            }
            "refresh_mhz" => mode.refresh_mhz = number(value).map_or(0, |(n, _)| n),
            "preferred" => mode.preferred = matches!(value, "1" | "true"),
            _ => (),
        }
    }
    mode.has_full_timings = got_h && got_v && mode.clock_khz > 0;
    if mode.has_full_timings && mode.refresh_mhz == 0 {
        mode.refresh_mhz = refresh(mode.clock_khz, mode.htotal, mode.vtotal);
    }
    if mode.hdisplay == 0 || mode.vdisplay == 0 {
        return None;
    }
    if mode.name[0] == 0 {
        put(
            &mut mode.name,
            &format!("{}x{}", mode.hdisplay, mode.vdisplay),
        );
    }
    Some(mode)
}

pub fn modes(path: &Path, out: &mut FricoDisplayModeList) -> Result<(), String> {
    *out = FricoDisplayModeList::default();
    put(&mut out.source, "modes_file");
    for line in lines(path, 511).map_err(|e| {
        format!(
            "cannot open modes file '{}': {}",
            path.display(),
            describe(e)
        )
    })? {
        let line = trim(&line);
        if let Some(s) = line.strip_prefix("mode ") {
            if let Some(slot) = out.modes.get_mut(out.mode_count as usize) {
                if let Some(mode) = descriptor(s) {
                    *slot = mode;
                    out.mode_count += 1;
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "driver" => put(&mut out.driver_name, value),
            "connector" => {
                put(&mut out.connector_name, value);
                if out.connector_type == 0 {
                    out.connector_type = connector_type(value);
                }
            }
            "connector_type" => {
                out.connector_type = if value == "DSI" {
                    FRICO_DRM_CONNECTOR_TYPE_DSI
                } else {
                    number(value).map_or(0, |(n, _)| n)
                }
            }
            "status" => put(&mut out.connection_status, value),
            "size_mm" => {
                if let Some([w, h]) = numbers(value, 'x') {
                    (out.mm_width, out.mm_height) = (w, h);
                }
            }
            _ => (),
        }
    }
    out.populated = true;
    Ok(())
}

unsafe extern "C" {
    fn gfx_drm_version(fd: i32, version: *mut drm_version) -> i32;
    fn gfx_drm_resources(fd: i32, resources: *mut drm_mode_card_res) -> i32;
    fn gfx_drm_connector(fd: i32, connector: *mut drm_mode_get_connector) -> i32;
}

pub fn card(path: &Path, out: &mut FricoDisplayModeList) -> Result<(), String> {
    *out = FricoDisplayModeList::default();
    put(&mut out.source, "drm_uapi_readonly");
    // Read-only, opt-in; Linux can still assign implicit DRM master to a first opener.
    let file = File::open(path).map_err(|e| {
        format!(
            "cannot open DRM device '{}' read-only: {}",
            path.display(),
            describe(e)
        )
    })?;
    let fd = file.as_raw_fd();
    let error = || describe(io::Error::last_os_error());
    let mut name = [0 as c_char; 64];
    let mut version = drm_version {
        name_len: 63,
        name: name.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: Every ioctl receives a live UAPI struct and any storage it references
    // remains writable for the indicated count. The shim exposes only read-only queries.
    if unsafe { gfx_drm_version(fd, &mut version) } == 0 {
        name[version.name_len.min(63) as usize] = 0;
        put(&mut out.driver_name, &text(&name));
    }
    let mut resources = drm_mode_card_res::default();
    if unsafe { gfx_drm_resources(fd, &mut resources) } != 0 {
        return Err(format!(
            "DRM_IOCTL_MODE_GETRESOURCES failed on '{}': {}",
            path.display(),
            error()
        ));
    }
    if resources.count_connectors == 0 {
        return Err(format!(
            "DRM device '{}' exposes zero connectors",
            path.display()
        ));
    }
    let mut ids = [0_u32; 64];
    let requested = resources.count_connectors.min(ids.len() as u32);
    let mut resources = drm_mode_card_res {
        count_connectors: requested,
        connector_id_ptr: ids.as_mut_ptr() as u64,
        ..Default::default()
    };
    if unsafe { gfx_drm_resources(fd, &mut resources) } != 0 {
        return Err(format!(
            "DRM_IOCTL_MODE_GETRESOURCES (connectors) failed: {}",
            error()
        ));
    }
    for id in ids
        .into_iter()
        .take(resources.count_connectors.min(requested) as usize)
    {
        let mut first = drm_mode_modeinfo::default();
        // A nonzero mode count queries cached modes without probing hardware.
        let mut connector = drm_mode_get_connector {
            connector_id: id,
            count_modes: 1,
            modes_ptr: (&mut first as *mut drm_mode_modeinfo) as u64,
            ..Default::default()
        };
        if unsafe { gfx_drm_connector(fd, &mut connector) } != 0 {
            continue;
        }
        let dsi = connector.connector_type == FRICO_DRM_CONNECTOR_TYPE_DSI;
        if out.populated && !dsi {
            continue;
        }
        let mut modes = [drm_mode_modeinfo::default(); FRICO_MAX_DISPLAY_MODES as usize];
        let count = connector.count_modes.min(FRICO_MAX_DISPLAY_MODES);
        let mut count_read = 0;
        if count > 0 {
            let mut filled = drm_mode_get_connector {
                connector_id: id,
                count_modes: count,
                modes_ptr: modes.as_mut_ptr() as u64,
                ..Default::default()
            };
            if unsafe { gfx_drm_connector(fd, &mut filled) } == 0 {
                connector = filled;
                count_read = count.min(filled.count_modes);
            }
        }
        out.connector_type = connector.connector_type;
        put(
            &mut out.connector_name,
            &format!(
                "{}-{}",
                if dsi { "DSI" } else { "CONN" },
                connector.connector_type_id
            ),
        );
        put(
            &mut out.connection_status,
            match connector.connection {
                1 => "connected",
                2 => "disconnected",
                _ => "unknown",
            },
        );
        (out.mm_width, out.mm_height) = (connector.mm_width, connector.mm_height);
        out.mode_count = count_read;
        for (out, m) in out.modes.iter_mut().zip(modes).take(count_read as usize) {
            let full = m.clock > 0 && m.htotal > 0 && m.vtotal > 0;
            *out = FricoDisplayMode {
                hdisplay: m.hdisplay.into(),
                vdisplay: m.vdisplay.into(),
                clock_khz: m.clock,
                hsync_start: m.hsync_start.into(),
                hsync_end: m.hsync_end.into(),
                htotal: m.htotal.into(),
                vsync_start: m.vsync_start.into(),
                vsync_end: m.vsync_end.into(),
                vtotal: m.vtotal.into(),
                preferred: m.type_ & DRM_MODE_TYPE_PREFERRED != 0,
                has_full_timings: full,
                refresh_mhz: if full {
                    refresh(m.clock, m.htotal.into(), m.vtotal.into())
                } else {
                    m.vrefresh.wrapping_mul(1_000)
                },
                ..Default::default()
            };
            put(&mut out.name, &text(&m.name));
        }
        out.populated = true;
        if dsi {
            break;
        }
    }
    if out.populated {
        Ok(())
    } else {
        Err(format!(
            "no readable DRM connectors found on '{}'",
            path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::select_display;
    use std::{
        os::unix::fs::symlink,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "frico-gfx-display-test-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_file(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }

    fn make_flat_card(
        root: &Path,
        card: &str,
        connector: &str,
        uevent: Option<&str>,
        driver_link: Option<&str>,
        status: &str,
        modes: &str,
    ) {
        let device = root.join(card).join("device");
        fs::create_dir_all(&device).unwrap();
        if let Some(body) = uevent {
            write_file(&device.join("uevent"), body);
        }
        if let Some(target) = driver_link {
            symlink(target, device.join("driver")).unwrap();
        }
        let conn = root.join(format!("{card}-{connector}"));
        write_file(&conn.join("status"), status);
        write_file(&conn.join("modes"), modes);
    }

    #[test]
    fn phoenix_msm_dpu_uevent_and_symlink_preserve_raw_name() {
        let tmp = TempDir::new("uevent");
        make_flat_card(
            tmp.path(),
            "card0",
            "DSI-1",
            Some("DRIVER=msm_dpu\nOF_COMPATIBLE_0=qcom,sm8250-dpu\n"),
            None,
            "connected\n",
            "4320x2160\n4320x2160\n",
        );
        let mut list = FricoDisplayModeList::default();
        sysfs(tmp.path(), &mut list).unwrap();
        assert_eq!(text(&list.source), "drm_sysfs");
        assert_eq!(text(&list.driver_name), "msm_dpu");
        assert_eq!(text(&list.connector_name), "card0-DSI-1");
        let sel = select_display(Some(&list), 90);
        assert!(sel.ready && sel.driver_is_msm && sel.connector_is_dsi);
        assert!(!sel.is_live_source && !sel.refresh_verified && !sel.mode_advertised);

        // Matching uevent + driver symlink succeeds and preserves raw msm_dpu name.
        symlink(
            "../../../../bus/platform/drivers/msm_dpu",
            tmp.path().join("card0/device/driver"),
        )
        .unwrap();
        sysfs(tmp.path(), &mut list).unwrap();
        assert_eq!(text(&list.driver_name), "msm_dpu");
        assert!(select_display(Some(&list), 90).ready);
    }

    #[test]
    fn phoenix_platform_driver_symlink_layout_works_without_uevent_driver() {
        let tmp = TempDir::new("phoenix-symlink");
        let base = tmp.path();
        let drv = base.join("sys/bus/platform/drivers/msm_dpu");
        let dpu = base.join(
            "sys/devices/platform/soc@0/ae00000.display-subsystem/ae01000.display-controller",
        );
        let primary = dpu.join("drm/card7");
        let dsi = primary.join("card7-DSI-2");
        let drm = base.join("sys/class/drm");
        fs::create_dir_all(&drv).unwrap();
        fs::create_dir_all(&dsi).unwrap();
        fs::create_dir_all(&drm).unwrap();
        // uevent present without DRIVER= must still resolve via device/driver symlink.
        write_file(&dpu.join("uevent"), "OF_NAME=display-controller\n");
        symlink(&drv, dpu.join("driver")).unwrap();
        symlink(&dpu, primary.join("device")).unwrap();
        symlink(&primary, dsi.join("device")).unwrap();
        write_file(&dsi.join("status"), "connected\n");
        write_file(&dsi.join("modes"), "4320x2160\n");
        symlink(&primary, drm.join("card7")).unwrap();
        symlink(&dsi, drm.join("card7-DSI-2")).unwrap();

        let mut list = FricoDisplayModeList::default();
        sysfs(&drm, &mut list).unwrap();
        assert_eq!(text(&list.driver_name), "msm_dpu");
        assert_eq!(text(&list.connector_name), "card7-DSI-2");
        let sel = select_display(Some(&list), 90);
        assert!(sel.ready && sel.driver_is_msm && sel.connector_is_dsi);
        assert!(!sel.is_live_source && !sel.refresh_verified && !sel.mode_advertised);
    }

    #[test]
    fn rejects_uevent_vs_symlink_and_duplicate_driver_mismatches() {
        for (uevent, link) in [
            (
                "DRIVER=msm_dpu\n",
                "../../../../bus/platform/drivers/amdgpu",
            ),
            ("DRIVER=msm_dpu\n", "../../../../bus/platform/drivers/msm"),
            ("DRIVER=msm\n", "../../../../bus/platform/drivers/msm_dpu"),
        ] {
            let tmp = TempDir::new("mismatch");
            make_flat_card(
                tmp.path(),
                "card0",
                "DSI-1",
                Some(uevent),
                Some(link),
                "connected\n",
                "4320x2160\n",
            );
            let mut list = FricoDisplayModeList::default();
            let err = sysfs(tmp.path(), &mut list).unwrap_err();
            assert!(err.contains("conflicting DRM sysfs driver"), "{err}");
        }

        let dup = TempDir::new("dup-driver");
        make_flat_card(
            dup.path(),
            "card0",
            "DSI-1",
            Some("DRIVER=msm_dpu\nDRIVER=simpledrm\n"),
            None,
            "connected\n",
            "4320x2160\n",
        );
        let mut list = FricoDisplayModeList::default();
        let err = sysfs(dup.path(), &mut list).unwrap_err();
        assert!(err.contains("conflicting DRIVER entries"), "{err}");
    }

    #[test]
    fn multicard_selects_phoenix_and_refuses_unrelated_or_mixed_cards() {
        // Unrelated card0 + Phoenix card1 selects card1 cleanly without mixing.
        let multi = TempDir::new("multi-ok");
        make_flat_card(
            multi.path(),
            "card0",
            "DSI-1",
            Some("DRIVER=simpledrm\n"),
            None,
            "connected\n",
            "4320x2160\n",
        );
        make_flat_card(
            multi.path(),
            "card1",
            "DSI-1",
            Some("DRIVER=msm_dpu\n"),
            None,
            "connected\n",
            "4320x2160\n",
        );
        let mut list = FricoDisplayModeList::default();
        sysfs(multi.path(), &mut list).unwrap();
        assert_eq!(text(&list.connector_name), "card1-DSI-1");
        assert_eq!(text(&list.driver_name), "msm_dpu");
        assert!(select_display(Some(&list), 90).ready);

        // card0=msm_dpu without DSI + card1=simpledrm with DSI must never mix cards.
        let nomix = TempDir::new("no-mix");
        make_flat_card(
            nomix.path(),
            "card0",
            "HDMI-A-1",
            Some("DRIVER=msm_dpu\n"),
            None,
            "connected\n",
            "4320x2160\n",
        );
        make_flat_card(
            nomix.path(),
            "card1",
            "DSI-1",
            Some("DRIVER=simpledrm\n"),
            None,
            "connected\n",
            "4320x2160\n",
        );
        sysfs(nomix.path(), &mut list).unwrap();
        let sel = select_display(Some(&list), 90);
        assert!(!sel.ready);
        assert_eq!(text(&list.connector_name), "card0-HDMI-A-1");

        // Connector symlink claiming card0 but pointing device -> ../card1 is refused.
        let cross = TempDir::new("cross-card");
        make_flat_card(
            cross.path(),
            "card0",
            "DSI-1",
            Some("DRIVER=msm_dpu\n"),
            None,
            "connected\n",
            "4320x2160\n",
        );
        fs::create_dir_all(cross.path().join("card1/device")).unwrap();
        write_file(
            &cross.path().join("card1/device/uevent"),
            "DRIVER=simpledrm\n",
        );
        symlink(
            cross.path().join("card1"),
            cross.path().join("card0-DSI-1/device"),
        )
        .unwrap();
        let err = sysfs(cross.path(), &mut list).unwrap_err();
        assert!(err.contains("does not belong to 'card0'"), "{err}");
    }

    #[test]
    fn sysfs_negative_cases_and_modes_file_strictness() {
        // Missing driver metadata on sysfs fails closed.
        let nodrv = TempDir::new("no-driver");
        write_file(&nodrv.path().join("card0-DSI-1/status"), "connected\n");
        write_file(&nodrv.path().join("card0-DSI-1/modes"), "4320x2160\n");
        let mut list = FricoDisplayModeList::default();
        sysfs(nodrv.path(), &mut list).unwrap();
        let sel = select_display(Some(&list), 90);
        assert!(!sel.ready && !sel.driver_is_msm);
        assert!(text(&sel.diagnostic).starts_with("missing_drm_driver"));

        // Unprobed msm_dpu 1024x768 hazard still rejected while preserving driver_is_msm.
        let unprobed = TempDir::new("unprobed-dpu");
        make_flat_card(
            unprobed.path(),
            "card0",
            "DSI-1",
            Some("DRIVER=msm_dpu\n"),
            None,
            "unknown\n",
            "1024x768\n",
        );
        sysfs(unprobed.path(), &mut list).unwrap();
        let sel = select_display(Some(&list), 90);
        assert!(!sel.ready && sel.driver_is_msm && sel.unprobed_1024x768_hazard);

        // Non-sysfs modes_file with driver=msm_dpu must be rejected (expects DRM_VERSION "msm").
        let mfile = TempDir::new("modes-file");
        let path = mfile.path().join("modes.txt");
        write_file(
            &path,
            "driver=msm_dpu\nconnector=card0-DSI-1\nconnector_type=DSI\nstatus=connected\n\
             size_mm=92x46\nmode name=4320x2160@90 clock_khz=907932 h=4320,4428,4468,4534 \
             v=2160,2217,2221,2225 preferred=1\n",
        );
        modes(&path, &mut list).unwrap();
        assert_eq!(text(&list.driver_name), "msm_dpu");
        let sel = select_display(Some(&list), 90);
        assert!(!sel.ready && !sel.driver_is_msm);
        assert_eq!(
            text(&sel.diagnostic),
            "incompatible_drm_driver:msm_dpu (expected msm)"
        );
    }
}

// SPDX-License-Identifier: MIT

use crate::{abi::*, policy::refresh, put, text};
use std::{
    ffi::c_char,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    os::fd::AsRawFd,
    path::Path,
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

pub fn sysfs(path: &Path, out: &mut FricoDisplayModeList) -> Result<(), String> {
    *out = FricoDisplayModeList::default();
    put(&mut out.source, "drm_sysfs");
    let mut entries = fs::read_dir(path)
        .map_err(|e| {
            format!(
                "cannot open DRM sysfs dir '{}': {}",
                path.display(),
                describe(e)
            )
        })?
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("card") && name.contains('-') && entry.path().join("status").exists()
        });
    let chosen = entries
        .by_ref()
        .min_by_key(|e| {
            (
                !e.file_name().to_string_lossy().contains("-DSI-"),
                e.file_name(),
            )
        })
        .ok_or_else(|| format!("no DRM connector entries found under '{}'", path.display()))?;
    let name = chosen.file_name();
    let name = name.to_string_lossy();
    put(&mut out.connector_name, &name);
    out.connector_type = connector_type(&name);
    if let Some((card, _)) = name.split_once('-').filter(|(card, _)| card.len() < 64) {
        let device = path.join(card).join("device");
        let driver = lines(&device.join("uevent"), 255)
            .ok()
            .and_then(|mut lines| {
                lines.find_map(|line| {
                    trim(&line)
                        .strip_prefix("DRIVER=")
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
            })
            .or_else(|| {
                fs::read_link(device.join("driver"))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            });
        if let Some(driver) = driver {
            put(&mut out.driver_name, &driver);
        }
    }
    if let Ok(mut lines) = lines(&chosen.path().join("status"), 255) {
        if let Some(line) = lines.next() {
            put(&mut out.connection_status, trim(&line));
        }
    }
    if let Ok(lines) = lines(&chosen.path().join("modes"), 255) {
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

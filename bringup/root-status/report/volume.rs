// SPDX-License-Identifier: MIT
use super::{Query, bounded};
use std::{fs::File, os::unix::fs::MetadataExt};

fn property(query: &Query, unit: &str, field: &str) -> Option<Vec<u8>> {
    query(
        &[
            "/usr/bin/timeout",
            "-k",
            "1",
            "2",
            "/usr/bin/systemctl",
            "--user",
            "--no-pager",
            "show",
            unit,
            field,
            "--value",
        ],
        32,
    )
}

fn pid(query: &Query) -> Option<u32> {
    let data = property(query, "steam.service", "--property=MainPID")?;
    let pid = std::str::from_utf8(&data).ok()?.trim().parse().ok()?;
    (pid > 1).then_some(pid)
}

pub(super) fn handler(data: &[u8]) -> Option<&'static str> {
    if !data.ends_with(&[0]) {
        return None;
    }
    let mut values = data
        .split(|&b| b == 0)
        .filter_map(|item| item.strip_prefix(b"STEAM_ENABLE_VOLUME_HANDLER="));
    let result = match values.next() {
        Some(b"1") => "1",
        Some(b"0") => "0",
        Some(_) => "other",
        None => "unset",
    };
    values.next().is_none().then_some(result)
}

fn active(query: &Query) -> Option<&'static str> {
    // Read the launch environment, not the unit template or this terminal.
    let first = pid(query)?;
    let path = format!("/proc/{first}/environ");
    let file = File::open(&path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.uid() != 1000 {
        return None;
    }
    let setting = handler(&bounded(&file, 128 * 1024)?)?;
    if pid(query)? != first || std::fs::metadata(path).ok()?.ino() != meta.ino() {
        return None;
    }
    Some(setting)
}

pub(super) fn mixer(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data)
        .ok()?
        .strip_suffix('\n')?
        .strip_prefix("Volume: ")?;
    let (value, muted) = text
        .strip_suffix(" [MUTED]")
        .map_or((text, false), |v| (v, true));
    let (whole, fraction) = value.split_once('.')?;
    if !(1..=3).contains(&whole.len())
        || fraction.len() != 2
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(format!("{value} muted={muted}"))
}

fn default_sink(query: &Query) -> Option<String> {
    // A listening socket alone can activate a dormant server on connect.
    if property(query, "pipewire.service", "--property=ActiveState")? != b"active\n" {
        return None;
    }
    query(
        &[
            "/usr/bin/timeout",
            "-k",
            "1",
            "2",
            "/usr/bin/wpctl",
            "get-volume",
            "@DEFAULT_AUDIO_SINK@",
        ],
        64,
    )
    .and_then(|bytes| mixer(&bytes))
}

pub(super) fn current(query: &Query) -> String {
    let setting = active(query).unwrap_or("unavailable");
    let output = default_sink(query).unwrap_or_else(|| "unavailable".into());
    format!(
        "Current steam.service MainPID STEAM_ENABLE_VOLUME_HANDLER: {setting}\nCurrent default sink: {output}"
    )
}

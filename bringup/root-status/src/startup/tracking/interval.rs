// SPDX-License-Identifier: MIT
//! Independent lifecycle and camera tails. Journal receipt times only.
use super::{LIMIT, MAX_MS, clock_ms, marker, query, steamvr};
use serde_json::Value;

#[cfg(test)]
mod tests;

pub(super) const LIFE: &str = "--grep=IMU stream|Wear sensor:|SLAM tracking|6DoF:|HMD pose update thread|Headset worn|Headset taken off|Failed to reset VIT tracker";
pub(super) const CAMERA: &str = "--grep=frame set dropped:|frame counter moved from offset|No camera frames for 200 ms|no complete scene set for|Restarting the camera capture|Basalt: dropped|Basalt: replaced|frame set [0-9]+:";
const KEEP: usize = 24;

// Match the whole line. V1 tolerates arbitrary leading log context.
fn emitted(text: &str, level: &str, emitter: &str, pattern: &str) -> bool {
    let text = text.trim_start();
    let body = text
        .strip_prefix(level)
        .and_then(|s| s.strip_prefix(" ["))
        .and_then(|s| s.strip_prefix(emitter))
        .and_then(|s| s.strip_prefix("] "))
        .or_else(|| text.strip_prefix("driver: "))
        .unwrap_or(text);
    body.starts_with(pattern.split("{}").next().unwrap())
        && super::emitted(body, None, emitter, pattern)
}

// push_group, not the LED stream or pico4-slamd. These are commanded
// settings, sampled on submission 1 and every 250 thereafter. The exposure
// reference is the approved default, not a readback of the runtime limit.
fn scene(text: &str) -> Option<String> {
    let (_, tail) = text.split_once("frame set ")?;
    let (n, _) = tail.split_once(':')?;
    let number = n.parse::<u64>().ok()?;
    if number % 250 != 1 || number.to_string() != n {
        return None;
    }
    let pattern = super::DRIVER.iter().find(|entry| entry.2 == "first-set")?.1;
    if !emitted(
        text,
        "INFO",
        "push_group",
        &pattern.replacen("set 1:", "set {}:", 1),
    ) {
        return None;
    }
    let (_, timing) = tail.split_once(", latency ")?;
    let (age, setting) = timing.split_once(" ms, exposure ")?;
    let (lines, gain) = setting.split_once(" lines gain ")?;
    let (gain, _) = gain.split_once(", digital gain ")?;
    // The driver prints latency with %.1f. Reject malformed precision
    // before using it to select a band.
    if age.split_once('.')?.1.len() != 1 {
        return None;
    }
    let lines = lines.parse::<u32>().ok()?;
    let gain = gain.parse::<u32>().ok()?;
    let age = age.parse::<f64>().ok()?;
    // Rounded milliseconds from the first scene pulse key, not pose age.
    let band = if age.is_sign_negative() {
        'u'
    } else if age >= 40.0 {
        'l'
    } else {
        's'
    };
    let settings = match (lines, gain) {
        (400, 248) => 'b',
        (400, _) => 'e',
        (_, 248) => 'g',
        _ => 'n',
    };
    let kind = if number == 1 { 'f' } else { 'm' };
    Some(format!("{kind}{settings}{band}"))
}

// overpressure/packages a7886717, phoenix/pico4-monado. Keep the V1
// classifier and its two rejection templates; split only the new projection.
fn classify(row: &Value, text: &str, camera: bool) -> Option<&'static str> {
    if row["_UID"] != "1000" || text.contains("FIXTURE") {
        return None;
    }
    let text = text.trim_end();
    let known = if row["_SYSTEMD_USER_UNIT"] == "steamvr-logs.service" {
        let body = text.trim_start();
        let body = body.strip_prefix("- ").unwrap_or(body);
        let body = body.strip_prefix("monado: ").unwrap_or(body);
        match body {
            "Starting HMD pose update thread" | "Headset worn" | "Headset taken off" => {
                marker(row, body)
            }
            _ => None,
        }
    } else if row["_SYSTEMD_USER_UNIT"] == "steamvr.service" && row["_TRANSPORT"] == "stdout" {
        super::DRIVER.iter().find_map(|&(level, pattern, event)| {
            emitted(text, level, super::driver_emitter(pattern), pattern).then_some(event)
        })
    } else {
        None
    };
    if let Some(event) = known {
        return match (camera, event) {
            (true, "set-rejected") if text.contains(" exposed ") => Some("ex"),
            (true, "set-rejected") => Some("co"),
            (false, "imu-request") => Some("ir"),
            (false, "imu-lost") => Some("il"),
            (false, "imu-back") => Some("ib"),
            (false, "sensor-worn") => Some("sw"),
            (false, "sensor-off") => Some("so"),
            (false, "adapter-worn") => Some("aw"),
            (false, "adapter-off") => Some("ao"),
            (false, "tracker-start") => Some("ts"),
            (false, "pose-thread") => Some("pt"),
            (false, "fusion-start") => Some("fsu"),
            (false, "fusion-gap") => Some("fg"),
            (false, "position-hold") => Some("ph"),
            (false, "tracker-reset") => Some("rr"),
            (false, "test-reset") => Some("rt"),
            _ => None,
        };
    }
    if row["_SYSTEMD_USER_UNIT"] != "steamvr.service" || row["_TRANSPORT"] != "stdout" {
        return None;
    }
    let matches =
        |level: &str, emitter: &str, pattern: &str| emitted(text, level, emitter, pattern);
    if !camera {
        if matches(
            "INFO",
            "track_slam_pose",
            "6DoF: SLAM's world re-anchored (it jumped, or a new map after a reset)",
        ) {
            return Some("ra");
        }
        return matches("WARN", "t_slam_reset", "Failed to reset VIT tracker").then_some("rf");
    }
    if matches(
        "INFO",
        "handle_frame",
        "camera {} frame counter moved from offset {} to {}, adopted",
    ) {
        return Some("ca");
    }
    if matches("ERROR", "camera_thread", "No camera frames for 200 ms") {
        return Some("ct");
    }
    // Only the approved four-camera report, including its full discarded suffix.
    const CAM: &str = "cam {}: {} frames, {} late, {} again, SOF +{} ms, {} lines gain {}";
    let stall =
        format!("no complete scene set for {{}} s ({{}} started): {CAM}; {CAM}; {CAM}; {CAM}");
    if matches("WARN", "scene_stall", &stall) {
        return Some("cs");
    }
    for (why, code) in [
        ("a camera delivers no frames", "sc"),
        ("no complete scene set for 3 s", "nc"),
        ("no tracking camera frames for 1 s", "nt"),
        ("no camera frames for 1 s", "nf"),
        ("the capture did not start", "ns"),
        ("every camera failed", "ef"),
        ("the system slept", "sl"),
        ("PICO4_CAPTURE_RESTART_TEST_S", "te"),
    ] {
        if matches(
            "WARN",
            "restart_capture",
            &format!("Restarting the camera capture ({{}} so far): {why}"),
        ) {
            return Some(code);
        }
    }
    // Basalt uses cout, not Monado's level/function prefix. These are
    // throttled notifications of replacement, not individual losses.
    for (prefix, suffix, code) in [
        (
            "Basalt: dropped ",
            " old IMU samples (tracker behind)",
            "di",
        ),
        (
            "Basalt: replaced ",
            " waiting frame sets (tracker behind)",
            "rp",
        ),
    ] {
        if text
            .trim_start()
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .is_some_and(|n| {
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u64>().is_ok()
            })
        {
            return Some(code);
        }
    }
    None
}

fn tail(data: &[u8], camera: bool, start: u64, end: u64) -> Option<String> {
    bounded_tail(data, camera, start, end, KEEP, false)
}

// Only called for a complete, source-checked position-hold warning. Keep
// both %.2f values from this row or leave the legacy marker intact.
fn hold_values(text: &str) -> Option<(u16, u16)> {
    fn hundredths(value: &str) -> Option<u16> {
        let (whole, fraction) = value.split_once('.')?;
        if fraction.len() != 2 || whole.starts_with('0') && whole.len() > 1 {
            return None;
        }
        format!("{whole}{fraction}").parse().ok()
    }
    let (_, body) = text.split_once("6DoF: SLAM ran away (")?;
    let (speed, rest) = body.split_once(" m/s, its velocity ")?;
    let (error, _) = rest.split_once(" m/s off the IMU's")?;
    Some((hundredths(speed)?, hundredths(error)?))
}

pub(super) fn bounded_tail(
    data: &[u8],
    camera: bool,
    start: u64,
    end: u64,
    keep: usize,
    detailed: bool,
) -> Option<String> {
    if data.len() > LIMIT || (!data.is_empty() && !data.ends_with(b"\n")) {
        return None;
    }
    let mut events = Vec::new();
    let mut oldest = u64::MAX;
    let mut lines = 0;
    for line in data.split_inclusive(|&b| b == b'\n') {
        lines += 1;
        if lines > 128 {
            return None;
        }
        let row: Value = serde_json::from_slice(line).ok()?;
        let text = steamvr::message(&row["MESSAGE"])?;
        for field in ["_UID", "_SYSTEMD_USER_UNIT", "_TRANSPORT"] {
            if row[field].as_str()?.len() > 128 {
                return None;
            }
        }
        if row["_SYSTEMD_USER_UNIT"] == "steamvr-logs.service"
            && row["SYSLOG_IDENTIFIER"].as_str()?.len() > 128
        {
            return None;
        }
        let raw = row["__MONOTONIC_TIMESTAMP"].as_str()?;
        if raw.len() > 16 || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ms = raw.parse::<u64>().ok()? / 1000;
        oldest = oldest.min(ms);
        if (start..end).contains(&ms) {
            let code = if camera && text.contains(": frame - newest IMU ") {
                if row["_UID"] != "1000"
                    || row["_SYSTEMD_USER_UNIT"] != "steamvr.service"
                    || row["_TRANSPORT"] != "stdout"
                    || text.contains("FIXTURE")
                {
                    continue;
                }
                scene(text.trim_end())
            } else {
                classify(&row, &text, camera).map(str::to_owned)
            };
            if let Some(code) = code {
                let values = if detailed && code == "ph" {
                    hold_values(&text)
                } else {
                    None
                };
                events.push((ms, code, values));
            }
        }
    }
    // A cut through a tied millisecond cannot establish coverage at the edge.
    let coverage = if lines < 128 {
        "ok"
    } else if oldest < start {
        "limited"
    } else {
        "gap"
    };
    events.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let mut result = format!("{coverage}/{}", events.len());
    for (ms, code, values) in events.iter().skip(events.len().saturating_sub(keep)) {
        if let Some((speed, error)) = values {
            result.push_str(&format!(" ph:{speed}:{error}/{ms}"));
        } else {
            result.push_str(&format!(" {code}/{ms}"));
        }
    }
    Some(result)
}

fn project(start: u64, end: u64, life: Option<&[u8]>, cameras: Option<&[u8]>) -> String {
    let lane = |data: Option<&[u8]>, camera| {
        data.and_then(|bytes| tail(bytes, camera, start, end))
            .unwrap_or_else(|| "unavailable".into())
    };
    format!(
        "{start} {end} {} {}",
        lane(life, false),
        lane(cameras, true)
    )
}

pub(crate) fn sampler() -> impl FnMut() -> String {
    let mut previous = 0;
    move || {
        // Cut before either query. Rows in this millisecond or later belong
        // to the next request, including those arriving between helpers.
        let Some(end) = clock_ms().filter(|&t| t > previous && t <= MAX_MS) else {
            return "unavailable".into();
        };
        let start = std::mem::replace(&mut previous, end);
        let life = query("--lines=128", LIFE);
        let cameras = query("--lines=128", CAMERA);
        project(start, end, life.as_deref(), cameras.as_deref())
    }
}

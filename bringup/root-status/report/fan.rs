// SPDX-License-Identifier: MIT
//! Read the packaged daemon's last public snapshot. Never open the fan UART.
use serde_json::Value;
use std::{
    fs::File,
    os::unix::fs::OpenOptionsExt,
    time::{SystemTime, UNIX_EPOCH},
};

const CHANNELS: [&str; 14] = [
    "cpu0-thermal",
    "cpu1-thermal",
    "cpu2-thermal",
    "cpu3-thermal",
    "cpu4-top-thermal",
    "cpu5-top-thermal",
    "cpu6-top-thermal",
    "cpu7-top-thermal",
    "cpu4-bottom-thermal",
    "cpu5-bottom-thermal",
    "cpu6-bottom-thermal",
    "cpu7-bottom-thermal",
    "gpu-top-thermal",
    "gpu-bottom-thermal",
];

pub(super) fn current() -> String {
    let snapshot = || {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/run/pico4-fan/state.json")
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let bytes = super::bounded(file, 65536)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        summarize(&serde_json::from_slice(&bytes).ok()?, now)
    };
    snapshot().unwrap_or_else(|| "unavailable".into())
}

fn summarize(state: &Value, now: f64) -> Option<String> {
    let stamp = state["time"].as_f64()?;
    if stamp <= 0.0 || !(-0.1..=5.0).contains(&(now - stamp)) {
        return Some("stale".into());
    }
    match state.get("error")? {
        Value::Null => (),
        Value::String(s) if !s.is_empty() => return Some("mcu-error".into()),
        _ => return None,
    }
    if state["sleep"].as_bool()? {
        return Some("sleep".into());
    }
    let reason = state["reason"].as_str()?;
    let target = state["target"].as_u64()?;
    let duty = state["duty"].as_u64()?;
    // Sleep clears the tachometer until the next scheduled read after wake.
    let rpm = match state.get("rpm")? {
        Value::Null => "unknown".to_owned(),
        value => u16::try_from(value.as_u64()?).ok()?.to_string(),
    };
    if !matches!(reason, "table" | "hold" | "boost" | "failsafe")
        || state["boost"].as_bool()? != (reason == "boost")
        || target > 100
        || duty > 100
    {
        return None;
    }
    // Only count current mainline readings. Means can survive a read failure.
    let sensors = state["sensors"].as_object()?;
    let mut count = 0;
    let mut hottest = 0.0_f64;
    for name in CHANNELS {
        if let Some(t) = sensors.get(name).and_then(|s| s["now_c"].as_f64())
            && t > 0.0
            && t <= 110.0
        {
            count += 1;
            hottest = hottest.max(t);
        }
    }
    let peak = if count == CHANNELS.len()
        && sensors.len() == count
        && state["hottest_now_c"].as_f64() == Some(hottest)
    {
        format!("{hottest:.1}")
    } else {
        "unknown".into()
    };
    Some(format!(
        "{reason} duty={duty} target={target} rpm={rpm} sensors={count} peak={peak}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        let mut state = json!({
            "time": 1000.0, "sleep": false, "error": null,
            "reason": "table", "boost": false, "duty": 45, "target": 45,
            "rpm": 7784, "hottest_now_c": 74.2, "sensors": {}
        });
        for name in CHANNELS {
            state["sensors"][name] = json!({"now_c": 74.2, "mean_c": 70.9});
        }
        state
    }

    #[test]
    fn snapshot_with_missing_or_stale_readings() {
        let mut s = sample();
        assert_eq!(
            summarize(&s, 1005.0).unwrap(),
            "table duty=45 target=45 rpm=7784 sensors=14 peak=74.2"
        );
        for now in [1005.1, 999.8] {
            assert_eq!(summarize(&s, now).unwrap(), "stale");
        }
        s["sensors"]["gpu-top-thermal"]["now_c"] = Value::Null;
        assert!(
            summarize(&s, 1001.0)
                .unwrap()
                .ends_with("sensors=13 peak=unknown")
        );
        s["sensors"] = json!({});
        s["reason"] = json!("failsafe");
        s["target"] = json!(100);
        assert_eq!(
            summarize(&s, 1001.0).unwrap(),
            "failsafe duty=45 target=100 rpm=7784 sensors=0 peak=unknown"
        );
    }

    #[test]
    fn wake_before_next_speed_read() {
        let mut s = sample();
        s["rpm"] = Value::Null;
        s["sleep"] = json!(true);
        assert_eq!(summarize(&s, 1000.0).unwrap(), "sleep");
        s["sleep"] = json!(false);
        assert_eq!(
            summarize(&s, 1001.0).unwrap(),
            "table duty=45 target=45 rpm=unknown sensors=14 peak=74.2"
        );
        s["rpm"] = json!(0);
        assert!(summarize(&s, 1001.0).unwrap().contains(" rpm=0 "));
        s.as_object_mut().unwrap().remove("rpm");
        assert_eq!(summarize(&s, 1001.0), None);
    }

    #[test]
    fn withhold_bad_or_inconsistent_evidence() {
        for (key, bad) in [
            ("duty", json!(101)),
            ("target", json!(-1)),
            ("rpm", json!(65536)),
            ("rpm", json!("unknown")),
            ("reason", json!("private")),
            ("boost", json!(true)),
            ("error", json!(false)),
            ("sensors", Value::Null),
            ("sleep", Value::Null),
            ("time", Value::Null),
        ] {
            let mut s = sample();
            s[key] = bad;
            assert_eq!(summarize(&s, 1001.0), None, "{key}");
        }
        let mut s = sample();
        s["hottest_now_c"] = json!(77.0);
        assert!(summarize(&s, 1001.0).unwrap().ends_with("peak=unknown"));
        s["sleep"] = json!(true);
        assert_eq!(summarize(&s, 1001.0).unwrap(), "sleep");
        s["error"] = json!("private detail");
        assert_eq!(summarize(&s, 1001.0).unwrap(), "mcu-error");
    }
}

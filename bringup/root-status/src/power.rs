// SPDX-License-Identifier: MIT
//! One passive sample of the Phoenix battery and packaged fan daemon.
use serde_json::Value;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn read(path: &Path, limit: u64) -> Option<String> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    let size = file.take(limit + 1).read_to_string(&mut text).ok()?;
    (size as u64 <= limit).then_some(text)
}

fn number(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "?".into(), |n| n.to_string())
}

fn flag(value: Option<bool>) -> char {
    match value {
        Some(true) => '1',
        Some(false) => '0',
        None => '?',
    }
}

fn fan(text: &str, now: Option<f64>) -> String {
    let state = serde_json::from_str::<Value>(text).unwrap_or_default();
    let fresh = state["time"]
        .as_f64()
        .zip(now)
        .filter(|(stamp, _)| *stamp > 0.0)
        .map(|(stamp, now)| (-0.1..=5.0).contains(&(now - stamp)));
    let error = match state.get("error") {
        Some(Value::Null) => Some(false),
        Some(Value::String(s)) if !s.is_empty() => Some(true),
        _ => None,
    };
    let sleep = state["sleep"].as_bool();
    let current = fresh == Some(true) && error == Some(false) && sleep == Some(false);
    // Dry runs also publish "duty", but never measure RPM. Never use "target".
    let rpm = state["rpm"]
        .as_u64()
        .filter(|n| current && *n <= u16::MAX.into());
    let duty = state["duty"]
        .as_u64()
        .filter(|n| rpm.is_some() && *n <= 100);
    format!(
        "{} {} {}{}{}",
        number(duty),
        number(rpm),
        flag(error),
        flag(sleep),
        flag(fresh)
    )
}

fn sample(root: &Path) -> String {
    let battery = root.join("sys/class/power_supply/battery");
    let field = |name: &str| {
        read(&battery.join(name), 64).map(|s| s.strip_suffix('\n').unwrap_or(&s).to_owned())
    };
    let capacity = field("capacity")
        .and_then(|s| s.parse::<u8>().ok())
        .filter(|n| *n <= 100);
    let status = match field("status").as_deref() {
        Some("Charging") => "charging",
        Some("Discharging") => "discharging",
        Some("Not charging") => "not-charging",
        Some("Full") => "full",
        _ => "?",
    };
    let temp = field("temp")
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|n| (-500..=1500).contains(n));
    let state = read(&root.join("run/pico4-fan/state.json"), 65536).unwrap_or_default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs_f64());
    format!(
        "{} {status} {} {}",
        number(capacity),
        number(temp),
        fan(&state, now)
    )
}

pub fn snapshot() -> String {
    sample(Path::new("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn independent_battery_fields() {
        let root = std::env::temp_dir().join(format!("power-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        assert_eq!(sample(&root), "? ? ? ? ? ???");
        let b = root.join("sys/class/power_supply/battery");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("temp"), "623\n").unwrap();
        fs::write(b.join("capacity"), "101\n").unwrap();
        assert_eq!(sample(&root), "? ? 623 ? ? ???");
        fs::write(b.join("capacity"), "0\n").unwrap();
        fs::write(b.join("status"), "Not charging\n").unwrap();
        fs::write(b.join("temp"), "-14\n").unwrap();
        assert_eq!(sample(&root), "0 not-charging -14 ? ? ???");
        fs::write(b.join("status"), "Charging\n").unwrap();
        fs::write(b.join("temp"), "99999").unwrap();
        fs::write(b.join("capacity"), "0".repeat(65)).unwrap();
        assert_eq!(sample(&root), "? charging ? ? ? ???");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_live_measurements_with_known_flags() {
        let state = serde_json::json!({"time":1000.0,"pid":123,"duty":35,"target":90,
            "rpm":5120,"sleep":false,"error":null,"reason":"table"});
        let check = |s: Value| fan(&s.to_string(), Some(1001.0));
        assert_eq!(check(state.clone()), "35 5120 001");
        for (key, value, expected) in [
            ("time", Value::from(995), "? ? 000"),
            ("time", Value::from(1100), "? ? 000"),
            ("time", Value::Null, "? ? 00?"),
            ("rpm", Value::Null, "? ? 001"),
            ("rpm", Value::from(0), "35 0 001"),
            ("rpm", Value::from(65536), "? ? 001"),
            ("error", Value::from("private"), "? ? 101"),
            ("sleep", Value::from(true), "? ? 011"),
            ("sleep", Value::from(0), "? ? 0?1"),
            ("duty", Value::from(101), "? 5120 001"),
        ] {
            let mut changed = state.clone();
            changed[key] = value;
            assert_eq!(check(changed), expected);
        }
        assert_eq!(fan("{", None), "? ? ???");
        assert_eq!(
            fan(r#"{"time":1000,"rpm":10,"sleep":false}"#, Some(1001.0)),
            "? ? ?01"
        );
    }
}

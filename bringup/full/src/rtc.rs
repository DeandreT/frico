// SPDX-License-Identifier: MIT
//! Best-effort, single read of the permanent boot's rtc0 before systemd.
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn attribute(dir: &Path, name: &str) -> Option<String> {
    let mut text = String::new();
    File::open(dir.join(name))
        .ok()?
        .take(129)
        .read_to_string(&mut text)
        .ok()?;
    let value = text.strip_suffix('\n')?;
    (text.len() <= 128
        && !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
    .then(|| value.to_owned())
}

fn millis(id: libc::clockid_t) -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable for the duration of the call.
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return None;
    }
    u64::try_from(ts.tv_sec)
        .ok()?
        .checked_mul(1000)?
        .checked_add(ts.tv_nsec as u64 / 1_000_000)
}

fn sample(dir: &Path, mut clock: impl FnMut(libc::clockid_t) -> Option<u64>) -> Option<String> {
    let name = attribute(dir, "name")?;
    let Some(device) = name.strip_prefix("rtc-pm8xxx ") else {
        return Some("RTC1 unsupported\n".into());
    };
    if device.is_empty() || device.contains(' ') {
        return None;
    }
    let selected = attribute(dir, "hctosys")?;
    if !matches!(selected.as_str(), "0" | "1") {
        return None;
    }
    let start = clock(libc::CLOCK_BOOTTIME)?;
    let raw = attribute(dir, "since_epoch")?;
    let real = clock(libc::CLOCK_REALTIME)?;
    let end = clock(libc::CLOCK_BOOTTIME)?;
    if !raw.bytes().all(|c| c.is_ascii_digit()) || end < start {
        return None;
    }
    let seconds = raw.parse::<u32>().ok()?;
    Some(format!(
        "RTC1 rtc-pm8xxx {selected} {seconds} {start} {real} {end}\n"
    ))
}

fn publish(path: &Path, data: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(data.as_bytes())?;
    file.set_permissions(Permissions::from_mode(0o644))
}

pub(crate) fn observe(dir: &Path, path: &Path) {
    if let Some(data) = sample(dir, millis) {
        let _ = publish(path, &data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn optional_snapshot() {
        let dir = std::env::temp_dir().join(format!("frico-rtc-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let out = dir.join("result");
        observe(&dir, &out);
        assert!(!out.exists());
        let put = |key: &str, value: &str| fs::write(dir.join(key), value).unwrap();
        put("name", "other device\n");
        assert_eq!(
            sample(&dir, |_| None).as_deref(),
            Some("RTC1 unsupported\n")
        );
        put("name", "rtc-pm8xxx pmic:rtc@6000\n");
        put("hctosys", "1\n");
        put("since_epoch", "4294967295\n");
        let mut clocks = [
            (libc::CLOCK_BOOTTIME, 15),
            (libc::CLOCK_REALTIME, 2000),
            (libc::CLOCK_BOOTTIME, 17),
        ]
        .into_iter();
        let row = sample(&dir, |id| {
            let (expected, ms) = clocks.next()?;
            assert_eq!(expected, id);
            Some(ms)
        });
        assert_eq!(
            row.as_deref(),
            Some("RTC1 rtc-pm8xxx 1 4294967295 15 2000 17\n")
        );
        assert!(sample(&dir, |_| None).is_none());
        let mut reversed = [7, 8, 6].into_iter();
        assert!(sample(&dir, |_| reversed.next()).is_none());
        observe(&dir, &dir);
        observe(&dir, &out);
        let saved = fs::read_to_string(&out).unwrap();
        assert!(saved.starts_with("RTC1 rtc-pm8xxx 1 4294967295 "));
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o644
        );
        put("since_epoch", "0\n");
        observe(&dir, &out);
        assert_eq!(fs::read_to_string(&out).unwrap(), saved);
        for bad in ["4294967296\n", "+1\n", "1\n2\n", "1", "-1\n"] {
            put("since_epoch", bad);
            assert!(sample(&dir, millis).is_none());
        }
        put("since_epoch", "0\n");
        put("hctosys", "2\n");
        assert!(sample(&dir, millis).is_none());
        put("hctosys", "0\n");
        assert!(sample(&dir, millis).is_some());
        put("name", &format!("rtc-pm8xxx {}\n", "a".repeat(128)));
        assert!(sample(&dir, millis).is_none());
        fs::remove_dir_all(dir).unwrap();
    }
}

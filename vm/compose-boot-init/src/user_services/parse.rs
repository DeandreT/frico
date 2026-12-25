// SPDX-License-Identifier: MIT
//! Pure bounded decoders for the user-service proof (busctl replies, procfs).

/// Bit 35 (`CAP_WAKE_ALARM`), the sole non-privileged capability bit upstream
/// systemd grants to the `user@.service` manager process. Child user services
/// must still hold zero permitted, effective, and ambient capabilities.
pub const CAP_WAKE_ALARM: u64 = 1u64 << 35;

/// `v s "<text>"` with no quotes, backslashes, or controls inside.
pub fn variant_str(bytes: &[u8]) -> Option<&str> {
    quoted(
        std::str::from_utf8(bytes)
            .ok()?
            .strip_suffix('\n')?
            .strip_prefix("v s ")?,
    )
}

/// `s "<text>"` (method replies returning a plain string).
pub fn plain_str(bytes: &[u8]) -> Option<&str> {
    quoted(
        std::str::from_utf8(bytes)
            .ok()?
            .strip_suffix('\n')?
            .strip_prefix("s ")?,
    )
}

/// `o "<object path>"`.
pub fn object_path(bytes: &[u8]) -> Option<&str> {
    quoted(
        std::str::from_utf8(bytes)
            .ok()?
            .strip_suffix('\n')?
            .strip_prefix("o ")?,
    )
    .filter(|path| path.starts_with('/'))
}

/// `v u <decimal>` in canonical form.
pub fn variant_u32(bytes: &[u8]) -> Option<u32> {
    let num = std::str::from_utf8(bytes)
        .ok()?
        .strip_suffix('\n')?
        .strip_prefix("v u ")?;
    let parsed: u32 = num.parse().ok()?;
    (parsed.to_string() == num).then_some(parsed)
}

/// `v a(so) <n> "<id>" "<path>" ...` returning the session object paths.
pub fn variant_sessions(bytes: &[u8]) -> Option<Vec<&str>> {
    let text = std::str::from_utf8(bytes)
        .ok()?
        .strip_suffix('\n')?
        .strip_prefix("v a(so) ")?;
    let (count, mut tail) = text.split_once(' ').unwrap_or((text, ""));
    let count: usize = count.parse().ok().filter(|&n| n <= 16)?;
    let mut paths = Vec::with_capacity(count);
    for index in 0..count * 2 {
        tail = tail.strip_prefix('"')?;
        let end = tail.find('"')?;
        let token = quoted_inner(&tail[..end])?;
        if index % 2 == 1 {
            paths.push(token);
        }
        tail = &tail[end + 1..];
        if index + 1 < count * 2 {
            tail = tail.strip_prefix(' ')?;
        }
    }
    tail.is_empty().then_some(paths)
}

fn quoted(text: &str) -> Option<&str> {
    quoted_inner(text.strip_prefix('"')?.strip_suffix('"')?)
}

fn quoted_inner(text: &str) -> Option<&str> {
    (!text.is_empty()
        && text.len() <= 256
        && !text
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\'))
    .then_some(text)
}

fn parse_cap_hex(value: &str) -> Option<u64> {
    (value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| u64::from_str_radix(value, 16).ok())
    .flatten()
}

/// Check capability lines in `/proc/<pid>/status`:
/// - All four (`CapInh`, `CapPrm`, `CapEff`, `CapAmb`) must be present and valid.
/// - `CapAmb` must always be zero.
/// - `CapInh` may contain no bit outside `CAP_WAKE_ALARM`.
/// - When `allow_wake_alarm_effective` is false (all user child services),
///   `CapPrm` and `CapEff` must be strictly zero.
/// - When `allow_wake_alarm_effective` is true (`systemd --user` manager only),
///   `CapPrm` and `CapEff` may contain no bit outside `CAP_WAKE_ALARM`.
pub fn caps_unprivileged(bytes: &[u8], allow_wake_alarm_effective: bool) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let eff_mask = if allow_wake_alarm_effective {
        CAP_WAKE_ALARM
    } else {
        0
    };
    let mut seen = [false; 4];
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (slot, allowed) = match key {
            "CapInh" => (0, CAP_WAKE_ALARM),
            "CapPrm" => (1, eff_mask),
            "CapEff" => (2, eff_mask),
            "CapAmb" => (3, 0u64),
            _ => continue,
        };
        if seen[slot] {
            return false;
        }
        let Some(bits) = parse_cap_hex(value.trim()) else {
            return false;
        };
        if (bits & !allowed) != 0 {
            return false;
        }
        seen[slot] = true;
    }
    seen == [true; 4]
}

/// Exact whole-line membership in a bounded colon-separated database.
pub fn has_line(bytes: &[u8], wanted: &str) -> Option<bool> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(text.lines().any(|line| line == wanted))
}

/// Number of colon-separated records whose first field equals `name`.
pub fn count_user_lines(bytes: &[u8], name: &str) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?;
    Some(
        text.lines()
            .filter(|line| line.split(':').next() == Some(name))
            .count(),
    )
}

/// Whitespace-separated `cgroup.controllers` contains every required controller.
pub fn has_controllers(bytes: &[u8], required: &[&str]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        let present: Vec<&str> = text.split_whitespace().collect();
        required.iter().all(|name| present.contains(name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busctl_replies_are_strict() {
        assert_eq!(variant_str(b"v s \"active\"\n"), Some("active"));
        assert_eq!(variant_str(b"v s \"active\""), None);
        assert_eq!(variant_str(b"s \"active\"\n"), None);
        assert_eq!(variant_str(b"v s \"a\\\"b\"\n"), None);
        assert_eq!(plain_str(b"s \"0123abcd\"\n"), Some("0123abcd"));
        assert_eq!(
            object_path(b"o \"/org/freedesktop/login1/user/_1000\"\n"),
            Some("/org/freedesktop/login1/user/_1000")
        );
        assert_eq!(object_path(b"o \"relative\"\n"), None);
        assert_eq!(variant_u32(b"v u 412\n"), Some(412));
        assert_eq!(variant_u32(b"v u 0412\n"), None);
        assert_eq!(variant_u32(b"u 412\n"), None);
    }

    #[test]
    fn session_lists_parse_exactly() {
        assert_eq!(
            variant_sessions(b"v a(so) 1 \"2\" \"/org/freedesktop/login1/session/_32\"\n"),
            Some(vec!["/org/freedesktop/login1/session/_32"])
        );
        assert_eq!(variant_sessions(b"v a(so) 0\n"), Some(vec![]));
        assert_eq!(
            variant_sessions(b"v a(so) 2 \"2\" \"/a\"\n"),
            None,
            "truncated list must be refused"
        );
        assert_eq!(variant_sessions(b"v a(so) 1 \"2\" \"/a\" \"x\"\n"), None);
    }

    #[test]
    fn procfs_and_account_decoders_fail_closed() {
        let zero = b"Name:\tsleep\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n";
        assert!(caps_unprivileged(zero, false));
        assert!(caps_unprivileged(zero, true));
        // Child service inheriting CAP_WAKE_ALARM in CapInh only has zero effective/permitted/ambient caps.
        let child_inh = b"CapInh:\t0000000800000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n";
        assert!(caps_unprivileged(child_inh, false));
        // Stock systemd --user holds CAP_WAKE_ALARM only; refused for child services.
        let manager = b"CapInh:\t0000000800000000\nCapPrm:\t0000000800000000\nCapEff:\t0000000800000000\nCapAmb:\t0000000000000000\n";
        assert!(caps_unprivileged(manager, true));
        assert!(!caps_unprivileged(manager, false));
        // Ambient CAP_WAKE_ALARM or any privileged bit (root, CAP_SYS_ADMIN, CAP_DAC_OVERRIDE) refused.
        for bad in [
            b"CapInh:\t0000000800000000\nCapPrm:\t0000000800000000\nCapEff:\t0000000800000000\nCapAmb:\t0000000800000000\n".as_slice(),
            b"CapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\nCapAmb:\t0000000000000000\n".as_slice(),
            b"CapInh:\t0000000000200000\nCapPrm:\t0000000000200000\nCapEff:\t0000000000200000\nCapAmb:\t0000000000000000\n".as_slice(),
            b"CapInh:\t0000000000000002\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n".as_slice(),
            b"CapEff:\t0000000000000000\n".as_slice(),
        ] {
            assert!(!caps_unprivileged(bad, true));
            assert!(!caps_unprivileged(bad, false));
        }
        let passwd = b"root:x:0:0::/root:/bin/bash\nfrico-user:!*:1000:1000:P:/run/frico-user:/usr/bin/false\n";
        assert_eq!(
            has_line(
                passwd,
                "frico-user:!*:1000:1000:P:/run/frico-user:/usr/bin/false"
            ),
            Some(true)
        );
        assert_eq!(has_line(passwd, "frico-user:!*:1000:1000"), Some(false));
        assert_eq!(count_user_lines(passwd, "frico-user"), Some(1));
        assert_eq!(count_user_lines(passwd, "nobody"), Some(0));
        assert_eq!(
            count_user_lines(b"frico-user:!*:1:::\nfrico-user:x:1:::\n", "frico-user"),
            Some(2)
        );
        assert!(has_controllers(
            b"cpu memory pids\n",
            &["memory", "pids", "cpu"]
        ));
        assert!(!has_controllers(
            b"memory pids\n",
            &["memory", "pids", "cpu"]
        ));
    }
}

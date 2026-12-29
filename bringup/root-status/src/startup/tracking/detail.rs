// SPDX-License-Identifier: MIT
//! Fixed projections of overpressure/packages a7886717 log_status and slamd.
use super::{LIMIT, MAX_MS, clock_ms, interval, journal, query, steamvr};
use serde_json::Value;

#[cfg(test)]
mod tests;

fn number(s: &str) -> Option<u64> {
    let n = s.parse::<u64>().ok()?;
    (n.to_string() == s).then_some(n)
}

fn fixed(s: &str, digits: usize) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    s.split_once('.').is_some_and(|(a, b)| {
        number(a).is_some() && b.len() == digits && b.bytes().all(|c| c.is_ascii_digit())
    })
}

// Match even the discarded position and tilt fields. Missing transforms
// legitimately produce nan. Never copy these fields into a response.
fn hand(s: &str) -> Option<String> {
    let (tracked, s) = s.split_once(" (IMU ")?;
    let (imu, s) = s.split_once("), method ")?;
    let (method, s) = s.split_once(", ")?;
    let (led, s) = s.split_once(" LEDs (")?;
    let (inliers, s) = s.split_once(" inliers, ")?;
    let (residual, s) = s.split_once(" px), at ")?;
    let (position, tilt) = s.split_once(" m, 3DoF up ")?;
    let tilt = tilt.strip_suffix(" deg from the accelerometer")?;
    let led = number(led)?;
    let inliers = number(inliers)?;
    if !matches!(tracked, "tracked" | "untracked")
        || !matches!(imu, "on" | "off")
        || !matches!(method, "-1" | "0" | "1" | "2" | "3")
        || led > i32::MAX as u64
        || inliers > led
        || !fixed(residual, 2)
        || !vector(position, 2)
        || !(matches!(tilt, "nan" | "-nan") || fixed(tilt, 1))
    {
        return None;
    }
    Some(format!("{tracked}/{imu}/{led}/{inliers}"))
}

fn vector(s: &str, digits: usize) -> bool {
    s.split(' ').count() == 3
        && s.split(' ')
            .all(|v| matches!(v, "nan" | "-nan") || fixed(v, digits))
}

struct Report {
    totals: [u64; 4],
    fields: String,
}

fn controller(text: &str) -> Option<Report> {
    let s = text.trim();
    let s = s.strip_prefix("INFO [log_status] ")?;
    let (sets, s) = s
        .strip_prefix("Controller tracking: ")?
        .split_once(" sets, ")?;
    let (solved, s) = s.split_once(" solved, ")?;
    let (timeouts, s) = s.split_once(" IMU timeouts; up in the body ")?;
    let (up, s) = s.split_once("; left ")?;
    let (left, right) = s.split_once("; right ")?;
    let totals = [number(sets)?, number(solved)?, number(timeouts)?, 0];
    if !vector(up, 3)
        || totals[0] == 0
        || totals[0] % 250 != 0
        || totals[1] > totals[0]
        || totals[2] > totals[0]
    {
        return None;
    }
    Some(Report {
        totals,
        fields: format!(
            "{sets}/{solved}/{timeouts}/{}/{}",
            hand(left)?,
            hand(right)?
        ),
    })
}

fn daemon(s: &str) -> Option<Report> {
    let (sets, s) = s.split_once(" frame sets, ")?;
    let (imu, s) = s.split_once(" IMU samples, ")?;
    let (tracked, s) = s.split_once(" tracked poses, ")?;
    let (skipped, s) = s.split_once(" skipped; IMU at ")?;
    let (temperature, s) = s.split_once(" C")?;
    let s = s.strip_prefix(" (none reported, default)").unwrap_or(s);
    let (delay, s) = s
        .strip_prefix("; pose ")?
        .split_once(" ms after its sample, longest gap between poses ")?;
    let (gap, cpu) = s.split_once(" ms; CPU ")?;
    number(cpu.strip_suffix(" % of one core")?)?;
    if !fixed(temperature, 1) || !fixed(delay, 1) || !fixed(gap, 1) || gap.starts_with('-') {
        return None;
    }
    let tenths = gap.replace('.', "").parse::<u64>().ok()?;
    let totals = [
        number(sets)?,
        number(imu)?,
        number(tracked)?,
        number(skipped)?,
    ];
    if totals[2] > totals[1] {
        return None;
    }
    Some(Report {
        totals,
        fields: format!("{sets}/{imu}/{tracked}/{skipped}/{tenths}"),
    })
}

#[derive(Default)]
struct History {
    // Stream IDs are used only for continuity; never sent to the host.
    previous: Option<(String, [u64; 4])>,
}

impl History {
    fn sample(&mut self, data: Option<&[u8]>, start: u64, end: u64, stock: bool) -> String {
        let mut previous = self.previous.take();
        let baseline = previous.is_none();
        let Some(data) = data.filter(|d| d.len() <= LIMIT && d.ends_with(b"\n")) else {
            return "unknown".into();
        };
        let rows = || -> Option<Vec<(u64, String, String)>> {
            let mut found = Vec::new();
            let mut oldest = u64::MAX;
            for (i, line) in data.split_inclusive(|&b| b == b'\n').enumerate() {
                let row: Value = serde_json::from_slice(line).ok()?;
                let us = number(row["__MONOTONIC_TIMESTAMP"].as_str()?)?;
                oldest = oldest.min(us / 1000);
                // A cut inside this interval can hide resets and loss events.
                if i >= 128 || (i == 127 && oldest >= start) || us / 1000 > MAX_MS {
                    return None;
                }
                if row["_TRANSPORT"] != "stdout"
                    || !(if stock {
                        row["_UID"] == "0"
                            && row["_SYSTEMD_UNIT"] == "pico4-slamd.service"
                            && row["SYSLOG_IDENTIFIER"] == "pico4-slamd"
                    } else {
                        row["_UID"] == "1000" && row["_SYSTEMD_USER_UNIT"] == "steamvr.service"
                    })
                {
                    continue;
                }
                let text = steamvr::message(&row["MESSAGE"])?;
                if !text.contains(if stock {
                    "pico4-slamd:"
                } else {
                    "Controller tracking:"
                }) {
                    continue;
                }
                if !(start..end).contains(&(us / 1000)) {
                    continue;
                }
                let stream = row["_STREAM_ID"].as_str()?;
                if stream.len() != 32 || !stream.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                found.push((us, stream.to_owned(), text));
            }
            Some(found)
        };
        let Some(mut rows) = rows() else {
            return "unknown".into();
        };
        rows.sort_by_key(|r| r.0);
        let mut latest = None;
        let mut reset = false;
        let mut losses = 0;
        let mut restarts = 0;
        let mut prior_time = None;
        let mut held = false;
        for (us, stream, text) in rows {
            if prior_time.replace(us) == Some(us) {
                return "unknown".into();
            }
            if previous.as_ref().is_some_and(|(id, _)| *id != stream) {
                reset = true;
                previous = None;
                latest = None;
            }
            let report = if stock {
                let Some(body) = text.strip_prefix("pico4-slamd: ") else {
                    return "unknown".into();
                };
                if let Some(hex) = body
                    .strip_prefix("tracking lost (error 0x")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    if hex.is_empty()
                        || hex.len() > 8
                        || !hex.bytes().all(|c| c.is_ascii_hexdigit())
                    {
                        return "unknown".into();
                    }
                    losses += 1;
                    continue;
                }
                if let Some((seconds, n)) = body
                    .strip_prefix("lost for over ")
                    .and_then(|s| s.split_once(" s; restarting the tracker (restart "))
                {
                    if number(seconds).is_none() || n.strip_suffix(')').and_then(number).is_none() {
                        return "unknown".into();
                    }
                    restarts += 1;
                    continue;
                }
                daemon(body)
            } else {
                controller(&text)
            };
            let Some(report) = report else {
                return "unknown".into();
            };
            held = report.totals[1] == 0;
            if let Some((_, old)) = &previous {
                reset |= old.iter().zip(report.totals).any(|(&a, b)| b < a)
                    || (!stock && old[0] == report.totals[0]);
                held |= old[1] >= report.totals[1];
            }
            previous = Some((stream, report.totals));
            latest = Some((end - us / 1000, report.fields));
        }
        let mut out = match latest {
            Some((age, fields)) if age <= 30_000 => {
                self.previous = previous;
                let epoch = if reset {
                    "reset"
                } else if baseline {
                    "baseline"
                } else {
                    "sample"
                };
                if held && !stock {
                    let totals = fields.split('/').take(3).collect::<Vec<_>>().join("/");
                    format!("{age}/{epoch}/{totals}/unknown")
                } else {
                    format!("{age}/{epoch}/{fields}")
                }
            }
            Some((age, _)) => format!("stale/{age}"),
            None => "unknown".into(),
        };
        if stock {
            out.push_str(&format!("/{losses}/{restarts}"));
        }
        out
    }
}

pub(crate) fn basalt() -> impl FnMut() -> String {
    let mut previous = 0;
    let mut hands = History::default();
    move || {
        let Some(end) = clock_ms().filter(|&t| t > previous && t <= MAX_MS) else {
            return "unavailable".into();
        };
        let start = std::mem::replace(&mut previous, end);
        let life = journal(
            "--lines=128",
            &format!("{}|Controller tracking:", interval::LIFE),
            true,
            false,
        );
        let camera = query("--lines=128", interval::CAMERA);
        let lane = |data: Option<&[u8]>, cam| {
            data.and_then(|d| interval::bounded_tail(d, cam, start, end, 16, true))
                .unwrap_or_else(|| "unavailable".into())
        };
        format!(
            "{start} {end} {} {} {}",
            lane(life.as_deref(), false),
            lane(camera.as_deref(), true),
            hands.sample(life.as_deref(), start, end, false)
        )
    }
}

#[cfg(feature = "stock-tracking")]
pub(crate) fn stock() -> impl FnMut() -> String {
    let mut feed = crate::stock::sampler();
    let mut previous = 0;
    let mut hands = History::default();
    let mut slamd = History::default();
    move || {
        let head = feed();
        let Some(end) = head
            .split_whitespace()
            .next()
            .and_then(number)
            .filter(|&t| t > previous && t <= MAX_MS)
        else {
            return "unavailable".into();
        };
        let start = std::mem::replace(&mut previous, end);
        let data = journal(
            "--lines=128",
            "--grep=Controller tracking:|^pico4-slamd: ([0-9]+ frame sets,|tracking lost|lost for over)",
            true,
            true,
        );
        format!(
            "{head} {start} {} {}",
            hands.sample(data.as_deref(), start, end, false),
            slamd.sample(data.as_deref(), start, end, true)
        )
    }
}

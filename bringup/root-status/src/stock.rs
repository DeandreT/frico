// SPDX-License-Identifier: MIT
//! Public PCO4FED7 metadata only. No mapping of the group-writable rings.
use std::fs::{self, File, Metadata};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

#[cfg(test)]
mod tests;

// overpressure/packages a7886717, phoenix/pico4-slamd/pico4_slam_feed.h
// (overpressure contributors, BSL-1.0). ARM64 little-endian layout.
const FEED: &str = "/dev/shm/pico4-slam";
const SIZE: u64 = 11_883_208;
const POSES: u64 = 192 + 8192 * 40;
const UNKNOWN: &str = "unknown unknown unknown unknown unknown unknown";

fn now_ns() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writable timespec, used only on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    u64::try_from(ts.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(ts.tv_nsec as u64)
}

fn video_gid() -> Option<u32> {
    let mut group = std::mem::MaybeUninit::uninit();
    let mut result = std::ptr::null_mut();
    let mut buf = [0u8; 4096];
    // SAFETY: the fixed name and caller-owned storage live through this lookup.
    unsafe {
        if libc::getgrnam_r(
            c"video".as_ptr(),
            group.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        ) != 0
            || result.is_null()
        {
            return None;
        }
        Some((*result).gr_gid)
    }
}

fn valid(m: &Metadata, uid: u32, gid: u32) -> bool {
    m.is_file()
        && m.uid() == uid
        && m.gid() == gid
        && m.nlink() == 1
        && m.mode() & 0o7777 == 0o660
        && m.len() == SIZE
}

#[derive(Clone, Copy)]
struct Sample {
    identity: (u64, u64),
    generation: u32,
    counts: [u64; 3],
    beat: u64,
    pose: Option<(i64, u32)>,
}

// Short reads, rotation and concurrent publication are inconclusive. pread
// avoids SIGBUS on truncation. No read crosses into room or sample fields.
fn snapshot(
    identity: (u64, u64),
    mut read: impl FnMut(u64, &mut [u8]) -> Option<()>,
) -> Option<Sample> {
    for _ in 0..3 {
        let mut header = [0; 48];
        read(0, &mut header)?;
        if &header[..8] != b"PCO4FED7" || header[8..12] != 1u32.to_le_bytes() {
            return None;
        }
        let generation = u32::from_le_bytes(header[12..16].try_into().ok()?);
        let word = |i: usize| u64::from_le_bytes(header[i..i + 8].try_into().unwrap());
        let counts = [word(24), word(16), word(32)];
        let pose = if generation != 0 && counts[2] != 0 {
            let at = POSES + (counts[2] - 1) % 4096 * 136;
            let mut ts = [0; 8];
            let mut confidence = [0; 4];
            read(at, &mut ts)?;
            read(at + 112, &mut confidence)?;
            Some((i64::from_le_bytes(ts), u32::from_le_bytes(confidence)))
        } else {
            None
        };
        let mut check = [0; 40];
        read(0, &mut check)?;
        if header[..40] == check {
            return Some(Sample {
                identity,
                generation,
                counts,
                beat: word(40),
                pose,
            });
        }
    }
    None
}

fn feed(path: &Path, uid: u32, gid: u32) -> Result<Sample, &'static str> {
    // Pin without opening an unexpected FIFO or device for I/O.
    let pin = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "absent"
            } else {
                "unknown"
            }
        })?;
    let meta = pin.metadata().map_err(|_| "unknown")?;
    if !valid(&meta, uid, gid) {
        return Err("invalid");
    }
    let mut fs = std::mem::MaybeUninit::uninit();
    // SAFETY: live descriptor and statfs output initialized on success.
    if unsafe {
        libc::fstatfs(pin.as_raw_fd(), fs.as_mut_ptr()) != 0
            || i128::from(fs.assume_init().f_type) != i128::from(libc::TMPFS_MAGIC)
    } {
        return Err("invalid");
    }
    let file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd())).map_err(|_| "unknown")?;
    let id = (meta.dev(), meta.ino());
    let sample = snapshot(id, |at, bytes| {
        (file.read_at(bytes, at).ok()? == bytes.len()).then_some(())
    })
    .ok_or("unknown")?;
    let after = fs::symlink_metadata(path).map_err(|_| "unknown")?;
    if !valid(&after, uid, gid) || (after.dev(), after.ino()) != id {
        return Err("unknown");
    }
    Ok(sample)
}

#[derive(Default)]
struct History {
    previous: Option<Sample>,
    since: u64,
    initial_poses: u64,
}

impl History {
    fn project(&mut self, data: Result<Sample, &str>, now: u64) -> String {
        let old = self.previous.take();
        let sample = match data {
            Ok(s) => s,
            Err(status) => return format!("{status} unknown {UNKNOWN}"),
        };
        self.previous = Some(sample);
        let generation = match old {
            _ if sample.generation == 0 => "waiting",
            None => "baseline",
            Some(p) if p.identity != sample.identity => "replaced",
            Some(p) if p.generation != sample.generation => "changed",
            Some(p) if p.counts.iter().zip(sample.counts).any(|(&a, b)| a > b) => "reset",
            _ => "same",
        };
        let beat = match now.checked_sub(sample.beat) {
            None => "unknown",
            Some(_) if sample.beat == 0 => "unknown",
            Some(age) if age < 1_000_000_000 => "recent",
            _ => "old",
        };
        if generation != "same" {
            self.since = now;
            self.initial_poses = sample.counts[2];
            return format!(
                "initialized {generation} unknown unknown unknown unknown unknown {beat}"
            );
        }
        let prior = old.unwrap();
        let [camera, imu, poses] = std::array::from_fn(|i| {
            if sample.counts[i] > prior.counts[i] {
                "advancing"
            } else {
                "stationary"
            }
        });
        // Pose slots have no generation tag. Never credit a retained result
        // until both publication and its sample time postdate our baseline.
        let (age, confidence) = match sample.pose {
            None => ("absent", "unknown"),
            Some((ts, c))
                if sample.counts[2] > self.initial_poses
                    && ts > 0
                    && (ts as u64) > self.since
                    && (ts as u64) <= now =>
            {
                (
                    if now - (ts as u64) < 200_000_000 {
                        "fresh"
                    } else {
                        "stale"
                    },
                    if c == 0 { "zero" } else { "positive" },
                )
            }
            _ => ("unknown", "unknown"),
        };
        let poses = if poses == "advancing" && age == "unknown" {
            "unknown"
        } else {
            poses
        };
        format!("initialized same {camera} {imu} {poses} {age} {confidence} {beat}")
    }
}

fn cdsp(root: &Path) -> Option<&'static str> {
    let mut found = None;
    for (index, entry) in fs::read_dir(root).ok()?.enumerate() {
        if index == 32 {
            return None;
        }
        let path = entry.ok()?.path();
        if fs::read_to_string(path.join("name")).ok()?.trim() != "cdsp" {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(match fs::read_to_string(path.join("state")).ok()?.trim() {
            "running" => "running",
            "offline" => "offline",
            "crashed" => "crashed",
            "suspended" => "suspended",
            _ => "unknown",
        });
    }
    found.or(Some("absent"))
}

const UNITS: [&str; 3] = [
    "pico4-cdsp.service",
    "pico4-cdsprpcd.service",
    "pico4-slamd.service",
];

fn services(data: &[u8]) -> Option<String> {
    let mut states = [None; 3];
    for block in std::str::from_utf8(data).ok()?.trim().split("\n\n") {
        let field = |key: &str| block.lines().find_map(|s| s.strip_prefix(key));
        let name = field("Id=")?;
        let index = UNITS.iter().position(|&id| id == name)?;
        if states[index].is_some() {
            return None;
        }
        states[index] = Some(
            match (
                field("LoadState=")?,
                field("ActiveState=")?,
                field("SubState=")?,
            ) {
                ("not-found", _, _) => "missing",
                ("loaded", "failed", _) => "failed",
                ("loaded", "activating", "auto-restart") => "restarting",
                ("loaded", "activating", _) => "starting",
                ("loaded", "active", "exited")
                    if index == 0 && field("Result=") == Some("success") =>
                {
                    "completed"
                }
                ("loaded", "active", "running") if index != 0 => "running",
                ("loaded", "inactive", _)
                    if field("ConditionResult=") == Some("no")
                        && field("ConditionTimestampMonotonic=")?.parse::<u64>().ok()? > 0 =>
                {
                    "skipped"
                }
                ("loaded", "inactive", _) => "inactive",
                _ => "unknown",
            },
        );
    }
    Some(format!("{} {} {}", states[0]?, states[1]?, states[2]?))
}

pub(super) fn sampler() -> impl FnMut() -> String {
    let mut history = History::default();
    move || {
        let units = crate::startup::run(&[
            "/usr/bin/timeout","-k","0.2","1.5","/usr/bin/systemctl","show",
            "--property=Id,LoadState,ActiveState,SubState,Result,ConditionResult,ConditionTimestampMonotonic",
            UNITS[0],UNITS[1],UNITS[2],
        ],4096).as_deref().and_then(services).unwrap_or_else(|| "unknown unknown unknown".into());
        let state = cdsp(Path::new("/sys/class/remoteproc")).unwrap_or("unknown");
        let data = video_gid()
            .ok_or("unknown")
            .and_then(|gid| feed(Path::new(FEED), 0, gid));
        let Some(now) = now_ns() else {
            history = History::default();
            return "unavailable".into();
        };
        format!(
            "{} {units} {state} {}",
            now / 1_000_000,
            history.project(data, now)
        )
    }
}

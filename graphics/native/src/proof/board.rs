// SPDX-License-Identifier: MIT
use super::{Fault::*, Result};
use std::{
    env,
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
};

const COMPAT: &[u8] = b"pico,phoenix\0qcom,sm8250\0";
const MARKER: &str = "/run/frico-display-test.boot";
const SERVICE: &str = "/frico-display-test.service";
const ENV: [(&str, &str); 3] = [
    ("PATH", "/usr/bin"),
    ("LC_ALL", "C"),
    ("HOME", "/home/steamos"),
];

fn identity(status: &str, cgroup: &str) -> bool {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|s| s.strip_prefix(key))
            .map(str::trim)
    };
    field("Uid:") == Some("1000\t1000\t1000\t1000")
        && field("NoNewPrivs:") == Some("1")
        && ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"]
            .iter()
            .all(|k| field(k) == Some("0000000000000000"))
        && cgroup
            .lines()
            .any(|s| s.starts_with("0::/") && s.ends_with(SERVICE))
}

fn conflict(name: &str) -> bool {
    [
        "gamescope",
        "steamwebhelper",
        "vrserver",
        "vrstartup",
        "vrcompositor",
        "monado",
        "Xwayland",
        "Xorg",
        "sddm",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || matches!(name, "X" | "steam" | "steam.sh")
}

fn idle() -> bool {
    if !matches!(
        Path::new("/run/user/1000/systemd/private").try_exists(),
        Ok(false)
    ) {
        return false;
    }
    let Ok(proc) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in proc {
        let Ok(entry) = entry else { return false };
        if entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            match fs::read_to_string(entry.path().join("comm")) {
                Ok(s) if conflict(s.trim_end()) => return false,
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return false,
                _ => {}
            }
        }
    }
    true
}

pub fn gate() -> Result<()> {
    let valid = cfg!(all(target_os = "linux", target_arch = "aarch64"))
        && env::args_os().skip(1).eq(["--phoenix-ram-display-test"])
        && env::current_exe().is_ok_and(|p| p == Path::new("/usr/lib/frico/display-test"))
        && env::vars_os().count() == ENV.len()
        && ENV
            .iter()
            .all(|(k, v)| env::var_os(k).is_some_and(|s| s == *v))
        && fs::metadata("/proc/self/fd/1").is_ok_and(|m| m.file_type().is_fifo())
        && fs::symlink_metadata(MARKER).is_ok_and(|m| {
            m.is_file()
                && m.uid() == 0
                && m.gid() == 0
                && m.mode() & 0o7777 == 0o444
                && m.nlink() == 1
        })
        && fs::read(MARKER).is_ok_and(|b| b == b"FRICO_DISPLAY_RAM_V1\n")
        && identity(
            &fs::read_to_string("/proc/self/status").unwrap_or_default(),
            &fs::read_to_string("/proc/self/cgroup").unwrap_or_default(),
        )
        && idle();
    valid.then_some(()).ok_or(Gate)
}

pub struct Node {
    card: PathBuf,
    pub primary: i64,
    pub render: i64,
    pub connector: u32,
}
fn text(p: &Path) -> Result<String> {
    Ok(fs::read_to_string(p)?.trim().to_owned())
}
fn minor(path: &Path) -> Result<i64> {
    let n: u32 = text(&path.join("dev"))?
        .strip_prefix("226:")
        .ok_or(Hardware)?
        .parse()
        .map_err(|_| Hardware)?;
    let dev = fs::symlink_metadata(Path::new("/dev/dri").join(path.file_name().ok_or(Hardware)?))?;
    if n > 255 || !dev.file_type().is_char_device() || dev.rdev() != ((226 << 8) | u64::from(n)) {
        return Err(Hardware);
    }
    Ok(n.into())
}
unsafe extern "C" {
    fn proof_dsi(fd: i32, id: u32, active: i32, legacy: *mut u8) -> i32;
}

impl Node {
    pub fn discover() -> Result<Self> {
        if !fs::read("/sys/firmware/devicetree/base/compatible").is_ok_and(|b| b == COMPAT) {
            return Err(Hardware);
        }
        let root = Path::new("/sys/class/drm");
        let mut found = None;
        for item in fs::read_dir(root)? {
            let path = item?.path();
            let name = path.file_name().and_then(|s| s.to_str()).ok_or(Hardware)?;
            let Some((card, _)) = name.split_once("-DSI-") else {
                continue;
            };
            let base = root.join(card);
            if !fs::read_link(base.join("device/driver"))?.ends_with("msm_dpu") {
                continue;
            }
            if found.is_some()
                || text(&path.join("status"))? != "connected"
                || !text(&path.join("modes"))?.lines().any(|m| m == "4320x2160")
            {
                return Err(Hardware);
            }
            if text(&path.join("enabled"))? != "disabled" {
                return Err(Busy);
            }
            let mut render = None;
            for child in fs::read_dir(base.join("device/drm"))? {
                let p = child?.path();
                if p.file_name()
                    .is_some_and(|s| s.as_encoded_bytes().starts_with(b"renderD"))
                    && render.replace(minor(&p)?).is_some()
                {
                    return Err(Hardware);
                }
            }
            found = Some(Self {
                card: Path::new("/dev/dri").join(card),
                primary: minor(&base)?,
                render: render.ok_or(Hardware)?,
                connector: text(&path.join("connector_id"))?
                    .parse()
                    .map_err(|_| Hardware)?,
            });
        }
        found.ok_or(Hardware)
    }
    pub fn open_idle(&self) -> Result<File> {
        if !idle() {
            return Err(Busy);
        }
        let fd = File::options()
            .read(true)
            .write(true)
            .open(&self.card)
            .map_err(|_| Access)?;
        if fd.metadata()?.rdev() != ((226 << 8) | self.primary as u64) {
            return Err(Hardware);
        }
        // SAFETY: libdrm's read-only master query takes one live primary fd.
        unsafe {
            let drm = libloading::Library::new("libdrm.so.2").map_err(|_| Unsupported)?;
            let master = drm
                .get::<unsafe extern "C" fn(i32) -> i32>(b"drmIsMaster\0")
                .map_err(|_| Unsupported)?;
            if master(fd.as_raw_fd()) != 1 || self.check(&fd, false).0 != 1 {
                return Err(Busy);
            }
        }
        Ok(fd)
    }
    pub fn check(&self, card: &File, active: bool) -> (u8, u8) {
        let mut legacy = 0;
        // SAFETY: card and the one-byte output live through this synchronous call.
        let result =
            unsafe { proof_dsi(card.as_raw_fd(), self.connector, active.into(), &mut legacy) };
        (result as u8, legacy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_unprivileged_service() {
        let s = "Uid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000";
        let c = "0::/system.slice/frico-display-test.service\n";
        assert!(identity(s, c));
        for bad in [
            s.replace("1000", "0"),
            s.replace("Privs:\t1", "Privs:\t0"),
            s.replace("0000", "0001"),
        ] {
            assert!(!identity(&bad, c));
        }
        assert!(!identity(s, "0::/user.slice"));
    }
    #[test]
    fn refuse_session_conflicts() {
        for name in [
            "gamescope",
            "vrcompositor",
            "steam",
            "sddm-helper",
            "Xwayland",
            "monado-service",
            "vrserver",
            "vrstartup",
            "Xorg",
        ] {
            assert!(conflict(name));
        }
        assert!(!conflict("display-test"));
    }
}

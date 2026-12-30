// SPDX-License-Identifier: MIT
//! Measured candidate admission on the single-process offline mount.
use super::generation::{Measurement, prepare};
use super::{Volume, require, seed};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, lchown};
use std::path::Path;

fn root() -> &'static Path {
    Path::new("/state")
}

impl Volume<'_> {
    /// Use the caller's trusted length and kernel measurement for both
    /// mounts. Only the generated seed phase can enable verity.
    pub fn migrate(&self, length: u64, digest: Measurement) -> io::Result<()> {
        self.checked_update(
            || {
                require(length > 0, "empty candidate")?;
                Self::measured(&digest.frame(root()), length, &digest.hex())?;
                match digest.state(root()).symlink_metadata() {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                    Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
                }
            },
            || prepare(root(), digest),
        )
    }
}

const PROFILE: &str = "upper/etc/NetworkManager/system-connections/test.nmconnection";
const FIFO: &str = "home/steamos/.steam/steam.pipe";
const USER: &str = "home/steamos/.local/share/Steam/user";
const PAIR: &str = "home/steamos/.local/share/pico4/paired-controllers";
const RUNTIME: &str = "home/steamos/.config/openxr/1/active_runtime.json";
const WRONG: Measurement = Measurement([0x11; 32]);

// Enter the copied home as its boot-time bind would, without making the
// private staging parent traversable. This guest has only one thread.
fn change(state: &Path) -> io::Result<()> {
    std::env::set_current_dir(state.join("home"))?;
    let result = (|| {
        // SAFETY: only change the effective UID, retaining saved root for unmount.
        if unsafe { libc::seteuid(1000) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut user = File::options()
            .write(true)
            .truncate(true)
            .open(USER.strip_prefix("home/").unwrap())?;
        user.write_all(b"changed")?;
        user.sync_all()
    })();
    // SAFETY: restore the guest's original effective UID before leaving home.
    if unsafe { libc::seteuid(0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    std::env::set_current_dir("/")?;
    result
}

fn check(base: &Path, legacy: bool, changed: bool) -> io::Result<()> {
    for (path, data, uid) in [
        ("home/frico-recovery", "home:generated", 1000),
        ("upper/var/lib/frico-recovery", "var:generated", 0),
        (PAIR, "paired", 1000),
        (PROFILE, "[connection]\nid=test\n", 0),
        (USER, if changed { "changed" } else { "initial" }, 1000),
    ] {
        let file = base.join(path);
        let m = file.symlink_metadata()?;
        require(
            m.is_file()
                && m.uid() == uid
                && m.gid() == uid
                && m.mode() & 0o7777 == 0o600
                && fs::read(file)? == data.as_bytes(),
            "state record",
        )?;
    }
    let fifo = base.join(FIFO).symlink_metadata()?;
    require(
        fifo.file_type().is_fifo()
            && fifo.nlink() == 1
            && fifo.uid() == 1000
            && fifo.gid() == 1000
            && fifo.mode() & 0o7777 == 0o640,
        "home FIFO",
    )?;
    let runtime = base.join(RUNTIME);
    require(
        runtime.read_link()?.as_os_str() == "/opt/steamvr/steamxr_linuxarm64.json"
            && runtime.symlink_metadata()?.uid() == 1000,
        "OpenXR selection",
    )?;
    let cache = base.join("home/steamos/.local/share/Steam/config/htmlcache");
    for (name, target) in [
        ("SingletonSocket", "/tmp/generated/SingletonSocket"),
        ("SingletonLock", "generated-123"),
        ("SingletonCookie", "12345"),
    ] {
        let path = cache.join(name);
        if legacy {
            require(
                path.read_link()?.as_os_str() == target,
                "original browser link",
            )?;
        } else {
            require(
                path.symlink_metadata()
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
                "copied browser link",
            )?;
        }
    }
    for (alias, dir) in [("sdkarm64", "linuxarm64"), ("binarm64", "steamrtarm64")] {
        let link = base.join("home/steamos/.steam").join(alias);
        let prefix = if legacy { "/home" } else { "../.." };
        require(
            link.read_link()?
                == Path::new(prefix)
                    .join("steamos/.local/share/Steam")
                    .join(dir)
                && (legacy || fs::read(link.join("marker"))? == dir.as_bytes()),
            "Steam alias",
        )?;
    }
    if legacy {
        require(
            fs::read(base.join("work/keep"))? == b"work",
            "original work",
        )?;
        require(
            fs::read(base.join("upper/keep"))? == b"upper",
            "original upper",
        )?;
    } else {
        require(
            !base.join("upper/keep").try_exists()?
                && fs::read_dir(base.join("work"))?.next().is_none(),
            "reused upper or work",
        )?;
        for path in [
            USER,
            FIFO,
            PAIR,
            PROFILE,
            "home/frico-recovery",
            "upper/var/lib/frico-recovery",
        ] {
            require(
                base.join(path).symlink_metadata()?.ino()
                    != root().join(path).symlink_metadata()?.ino(),
                "shared inode",
            )?;
        }
    }
    Ok(())
}

pub fn exercise(v: &Volume<'_>, case: &str) -> io::Result<()> {
    // Trusted guest input, independent of the contents or name found on disk.
    let plan: [u8; 40] = fs::read("/candidate.plan")?
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let length = u64::from_le_bytes(plan[..8].try_into().unwrap());
    let digest = Measurement(plan[8..].try_into().unwrap());
    let state = digest.state(root());
    let measured = || Volume::measured(&digest.frame(root()), length, &digest.hex());
    match case {
        "generation-seed" => v.mounted(true, || {
            seed(&root().join("frame.btrfs"))?;
            seed(&WRONG.frame(root()))?;
            for path in ["home/frico-recovery", USER, PAIR, FIFO, RUNTIME] {
                lchown(root().join(path), Some(1000), Some(1000))?;
            }
            v.original()?;
            check(root(), true, false)
        }),
        "generation-refuse" => {
            for (id, errno) in [
                (Measurement([0x22; 32]), libc::ENOENT),
                (Measurement([0x33; 32]), libc::ELOOP),
                (digest, libc::ENODATA),
            ] {
                require(
                    v.migrate(length, id).unwrap_err().raw_os_error() == Some(errno),
                    "candidate rejection",
                )?;
            }
            require(
                v.migrate(length, WRONG).unwrap_err().to_string() == "root measurement",
                "wrong measurement",
            )?;
            require(
                v.migrate(length, Measurement([0x44; 32]))
                    .unwrap_err()
                    .to_string()
                    == "root attributes",
                "linked candidate",
            )?;
            require(
                v.migrate(length + 4096, digest).unwrap_err().to_string() == "root attributes",
                "wrong length",
            )
        }
        "generation-enable" => v.mounted(true, || {
            v.original()?;
            seed(&digest.frame(root()))?;
            measured()
        }),
        "generation-migrate" => v.migrate(length, digest),
        "generation-conflict" => require(
            v.migrate(length, digest).unwrap_err().kind() == io::ErrorKind::AlreadyExists,
            "generation conflict",
        ),
        "generation-change" => v.checked_update(measured, || {
            check(root(), true, false)?;
            check(&state, false, false)?;
            change(&state)
        }),
        "generation-readback" => v.mounted(false, || {
            v.original()?;
            measured()?;
            check(root(), true, false)?;
            check(&state, false, true)
        }),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

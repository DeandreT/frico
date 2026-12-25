// SPDX-License-Identifier: MIT
//! The only graphics mount and unit admitted by the composed boot fixture.

use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::Path,
};

use crate::{Check, digest, file_digest, is_hex, open_regular, read_marker, relative};

pub const POLICY: &str = "foss-compose-user-graphics-v1";
pub const FLAG: &str = "/boot-user-graphics";
pub const PAYLOAD: &str = "/user-graphics";
pub const PREFIX: &str = "/run/frico-gfx";
pub const SESSION: &str = "/run/frico-gfx/bin/session";
pub const OUTPUT: &str = "/run/user/1000/frico-graphics";
pub const UNIT: &str = "frico-user-graphics.service";
pub const FRAME_LIMIT: u64 = 48 * 1024;
pub const CGROUP: &str =
    "/user.slice/user-1000.slice/user@1000.service/app.slice/frico-user-graphics.service";
const TOTAL_BYTES: u64 = 384 * 1024 * 1024;
const MANIFEST_LIMIT: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coexist {
    None,
    Xr,
    XrAudio,
}

mod session;
#[cfg(test)]
pub(crate) use session::XR_AUDIO_POST_REPAINT_WAIT;
pub use session::{run, worker};
const UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated headless graphics witness\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-gfx/bin/session --graphics-worker\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-graphics\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=135s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n";

const XR_COEXIST_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated headless graphics witness (XR coexistence)\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-gfx/bin/session --graphics-worker --xr-coexist\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-graphics\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=220s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n";

const XR_AUDIO_COEXIST_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated headless graphics witness (XR + audio coexistence)\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-gfx/bin/session --graphics-worker --xr-audio-coexist\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-graphics\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=330s\n\
TimeoutStopSec=8s\n\
KillMode=control-group\n";

fn invalid<T>(_: io::Error) -> Result<T, &'static str> {
    Err("graphics_payload")
}

fn inventory(root: &Path, dir: &Path, total: &mut u64, rows: &mut Vec<String>) -> Check {
    for entry in dir.read_dir().or_else(invalid)? {
        let path = entry.or_else(invalid)?.path();
        let rel = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .filter(|name| relative(name) && !name.contains(['\t', '\n', '\r']))
            .ok_or("graphics_payload")?;
        let meta = path.symlink_metadata().or_else(invalid)?;
        let mode = meta.mode() & 0o7777;
        if meta.uid() != 0 || meta.gid() != 0 || rows.len() >= 4096 {
            return Err("graphics_payload");
        }
        let row = if meta.is_dir() && mode == 0o755 {
            rows.push(format!("{rel}\td\t0755\n"));
            inventory(root, &path, total, rows)?;
            continue;
        } else if meta.is_file() && matches!(mode, 0o644 | 0o755) && meta.nlink() == 1 {
            *total = total
                .checked_add(meta.len())
                .filter(|n| *n <= TOTAL_BYTES)
                .ok_or("graphics_payload")?;
            let sha = file_digest(&path, TOTAL_BYTES).or_else(invalid)?;
            format!("{rel}\tf\t{mode:04o}\t{}\t{sha}\n", meta.len())
        } else if meta.is_symlink() && mode == 0o777 {
            let target = path.read_link().or_else(invalid)?;
            let target = target
                .to_str()
                .filter(|s| !s.contains(['\t', '\n', '\r']))
                .ok_or("graphics_payload")?;
            format!("{rel}\tl\t0777\t{target}\n")
        } else {
            return Err("graphics_payload");
        };
        rows.push(row);
    }
    Ok(())
}

pub fn admit(user: bool, pin: Option<&str>) -> Check<Option<String>> {
    let absent = |path: &str| crate::user_services::require_absent(Path::new(path));
    let manifest_path = "/user-graphics-manifest";
    if !read_marker(Path::new(FLAG), (0, 0), POLICY, "graphics_input")? {
        if pin.is_some() {
            return Err("graphics_input");
        }
        absent(PAYLOAD).map_err(|_| "graphics_input")?;
        absent(manifest_path).map_err(|_| "graphics_input")?;
        return Ok(None);
    }
    let pin = pin
        .filter(|value| user && is_hex(value, 64))
        .ok_or("graphics_input")?;
    let root = Path::new(PAYLOAD);
    let root_meta = root.symlink_metadata().or_else(invalid)?;
    if !root_meta.is_dir()
        || root_meta.uid() != 0
        || root_meta.gid() != 0
        || root_meta.mode() & 0o7777 != 0o755
    {
        return Err("graphics_payload");
    }
    let manifest = open_regular(manifest_path).or_else(invalid)?;
    let meta = manifest.metadata().or_else(invalid)?;
    if meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o7777 != 0o400 || meta.nlink() != 1 {
        return Err("graphics_payload");
    }
    let mut expected = Vec::new();
    manifest
        .take(MANIFEST_LIMIT + 1)
        .read_to_end(&mut expected)
        .or_else(invalid)?;
    if expected.len() as u64 > MANIFEST_LIMIT {
        return Err("graphics_payload");
    }
    if digest(&expected) != pin {
        return Err("graphics_payload");
    }
    let mut rows = Vec::new();
    inventory(root, root, &mut 0, &mut rows)?;
    rows.sort_unstable();
    let observed = rows.concat();
    if observed.as_bytes() != expected {
        return Err("graphics_payload");
    }
    Ok(Some(pin.to_owned()))
}

fn unit_bytes(coexist: Coexist) -> &'static [u8] {
    match coexist {
        Coexist::None => UNIT_BYTES,
        Coexist::Xr => XR_COEXIST_UNIT_BYTES,
        Coexist::XrAudio => XR_AUDIO_COEXIST_UNIT_BYTES,
    }
}

pub fn configure(runtime: &Path, root: &Path, coexist: Coexist) -> Check {
    const FAIL: &str = "graphics_runtime";
    let unit = runtime.join("systemd/user").join(UNIT);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(unit)
        .and_then(|mut file| file.write_all(unit_bytes(coexist)))
        .map_err(|_| FAIL)?;

    for denied in ["/dev/dri", "/dev/kvm"] {
        if !fs::symlink_metadata(denied).is_err_and(|err| err.kind() == io::ErrorKind::NotFound) {
            return Err(FAIL);
        }
    }
    let node = fs::symlink_metadata("/dev/udmabuf").map_err(|_| FAIL)?;
    if !node.file_type().is_char_device() || node.uid() != 0 {
        return Err(FAIL);
    }
    std::os::unix::fs::chown("/dev/udmabuf", None, Some(1000)).map_err(|_| FAIL)?;
    fs::set_permissions("/dev/udmabuf", Permissions::from_mode(0o660)).map_err(|_| FAIL)?;

    let tmp = root.join("tmp");
    if !tmp.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(FAIL);
    }
    let sockets = tmp.join(".X11-unix");
    fs::create_dir(&sockets).map_err(|_| FAIL)?;
    fs::set_permissions(sockets, Permissions::from_mode(0o1777)).map_err(|_| FAIL)?;

    // Xwayland's keymap compiler uses its compiled /usr/bin directory.
    // An absent-name alias on the RAM upper keeps both sealed lowers intact.
    symlink("/run/frico-gfx/bin/xkbcomp", root.join("usr/bin/xkbcomp")).map_err(|_| FAIL)?;
    let x11 = root.join("usr/share/X11");
    match x11.symlink_metadata() {
        Ok(meta) if meta.is_dir() => (),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&x11).map_err(|_| FAIL)?
        }
        _ => return Err(FAIL),
    }
    symlink(
        "/run/frico-gfx/usr/share/xkeyboard-config-2",
        x11.join("xkb"),
    )
    .map_err(|_| FAIL)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_templates_keep_standalone_and_xr_timings_unchanged() {
        let standalone = std::str::from_utf8(unit_bytes(Coexist::None)).unwrap();
        assert!(standalone.contains("ExecStart=/run/frico-gfx/bin/session --graphics-worker\n"));
        assert!(standalone.contains("RuntimeMaxSec=135s\n"));

        let xr = std::str::from_utf8(unit_bytes(Coexist::Xr)).unwrap();
        assert!(
            xr.contains("ExecStart=/run/frico-gfx/bin/session --graphics-worker --xr-coexist\n")
        );
        assert!(xr.contains("RuntimeMaxSec=220s\n"));

        let xr_audio = std::str::from_utf8(unit_bytes(Coexist::XrAudio)).unwrap();
        assert!(xr_audio.contains(
            "ExecStart=/run/frico-gfx/bin/session --graphics-worker --xr-audio-coexist\n"
        ));
        assert!(xr_audio.contains("RuntimeMaxSec=330s\n"));
    }
}

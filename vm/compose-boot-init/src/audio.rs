// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Opt-in `foss-compose-user-audio-v1` (and matched withheld-WirePlumber control)
//! admission, RAM-only unit/drop-in staging, and stock package pins.
//!
//! Runs strictly atop `foss-compose-user-services-v1` (mutually exclusive with
//! graphics and XR unless explicitly admitted by `/boot-user-xr-audio`) under
//! the locked UID/GID 1000 `systemd --user` manager. Stages only the two RAM
//! wants symlinks (or WirePlumber mask in negative mode), one fixed RAM-upper
//! PipeWire fallback-sink drop-in, and one fixed diagnostic worker unit.

use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::Path,
};

use crate::{
    Check,
    elf::{self, Header, Segment},
    file_digest, is_hex, open_regular,
};

mod receipts;
pub mod routing;
mod session;
mod worker;
pub(crate) use receipts::PositiveReceipts;
pub use session::run;
pub(crate) use session::{
    emit_packet, finish_worker_and_receipts, poll_ready, start_worker, teardown_units,
    verify_barrier_window, verify_live_pids_and_graph,
    verify_no_leftover_workers_and_zero_failed_units, verify_pre_activation,
    verify_static_and_pre_activation,
};
pub use worker::worker;
#[cfg(test)]
pub(crate) use worker::{WORKER_HOLD_STOP_TIME_COMBINED, WORKER_READY_TIME_COMBINED};

pub const POLICY: &str = "foss-compose-user-audio-v1";
pub const NEGATIVE_POLICY: &str = "foss-compose-user-audio-no-wireplumber-v1";
pub const FLAG: &str = "/boot-user-audio";
pub const PAYLOAD: &str = "/user-audio";
pub const PREFIX: &str = "/run/frico-audio";
pub const WORKER: &str = "/run/frico-audio/worker";
pub const CLIENT: &str = "/run/frico-audio/spa-alsa-probe";
pub const OUTPUT: &str = "/run/user/1000/frico-audio";
pub const UNIT: &str = "frico-user-audio.service";
pub const CGROUP: &str =
    "/user.slice/user-1000.slice/user@1000.service/app.slice/frico-user-audio.service";
pub const PIPEWIRE_CGROUP: &str =
    "/user.slice/user-1000.slice/user@1000.service/session.slice/pipewire.service";
pub const WIREPLUMBER_CGROUP: &str =
    "/user.slice/user-1000.slice/user@1000.service/session.slice/wireplumber.service";

pub const FALLBACK_SINK_NAME: &str = "auto_null";
pub const FALLBACK_SINK_FACTORY: &str = "support.null-audio-sink";
pub const PRODUCER_NODE_NAME: &str = "frico-user-audio-producer";
pub const CONSUMER_NODE_NAME: &str = "frico-user-audio-consumer";

pub const FALLBACK_DROPIN_REL: &str = "etc/pipewire/pipewire.conf.d/60-frico-fallback-sink.conf";
pub const FALLBACK_DROPIN_BYTES: &[u8] = b"\
# Opt-in RAM-only fallback software stereo sink for Frico user-audio proof.\n\
context.modules = [\n\
    { name = libpipewire-module-fallback-sink }\n\
]\n";

pub const PIPEWIRE_BIN: &str = "/usr/bin/pipewire";
pub const PIPEWIRE_SHA: &str = "04f8231c59aaeeee7c8ab7e08d7beda9789a91e038c332e88d82ec91e10f962d";
pub const WIREPLUMBER_BIN: &str = "/usr/bin/wireplumber";
pub const WIREPLUMBER_SHA: &str =
    "d2d07a76df15091c3af962b83cc66f2a19bf2397fa11e2503afecc798a892e38";
pub const PW_DUMP_BIN: &str = "/usr/bin/pw-dump";
pub const PW_DUMP_SHA: &str = "d0a12c04b15a5f92cdaa8bcc2411db345bbe22852de99f4ebf55c63e38e27452";
pub const PIPEWIRE_SOCKET_UNIT: &str = "/usr/lib/systemd/user/pipewire.socket";
pub const PIPEWIRE_SOCKET_SHA: &str =
    "0314a8abf591bc159e8af842a627917bb99f78f8bd8fee6f5e0f9157ca9da208";
pub const PIPEWIRE_SERVICE_UNIT: &str = "/usr/lib/systemd/user/pipewire.service";
pub const PIPEWIRE_SERVICE_SHA: &str =
    "2936e68f63d3a792739ad92919cd1592a5b7bbdcbcdcb2fc6360d715c84524c2";
pub const WIREPLUMBER_SERVICE_UNIT: &str = "/usr/lib/systemd/user/wireplumber.service";
pub const WIREPLUMBER_SERVICE_SHA: &str =
    "43f3df38c3d822906a9538ad4f976928705442a8e95579f52eabfa3072425708";
pub const FALLBACK_MODULE_SO: &str = "/usr/lib/pipewire-0.3/libpipewire-module-fallback-sink.so";
pub const FALLBACK_MODULE_SHA: &str =
    "290de2c3fecea1573fa4ef504791490bcee16227b38d2204a0bd40a7c6c48ca4";
pub const PICO4_QUANTUM_CONF: &str = "/etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf";
pub const PICO4_QUANTUM_SHA: &str =
    "5789e02ea04b1a1100faabd0805891703a8916d00be1ff90f428c16db831308f";
pub const PICO4_NO_CAMERAS_CONF: &str =
    "/etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf";
pub const PICO4_NO_CAMERAS_SHA: &str =
    "4bda117b2136fdfbf7125b51643f6c56558db37b233ae538798ee806e69e1efc";
pub const PICO4_SOUND_CARD_CONF: &str =
    "/etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf";
pub const PICO4_SOUND_CARD_SHA: &str =
    "f1e3ca483f05861a826224860af29c377c099d85ed063cd942b9f868a771a5e9";

pub const STOCK_PINS: [(&str, &str, u64); 10] = [
    (PIPEWIRE_BIN, PIPEWIRE_SHA, 1024 * 1024),
    (WIREPLUMBER_BIN, WIREPLUMBER_SHA, 1024 * 1024),
    (PW_DUMP_BIN, PW_DUMP_SHA, 1024 * 1024),
    (PIPEWIRE_SOCKET_UNIT, PIPEWIRE_SOCKET_SHA, 64 * 1024),
    (PIPEWIRE_SERVICE_UNIT, PIPEWIRE_SERVICE_SHA, 64 * 1024),
    (WIREPLUMBER_SERVICE_UNIT, WIREPLUMBER_SERVICE_SHA, 64 * 1024),
    (FALLBACK_MODULE_SO, FALLBACK_MODULE_SHA, 1024 * 1024),
    (PICO4_QUANTUM_CONF, PICO4_QUANTUM_SHA, 64 * 1024),
    (PICO4_NO_CAMERAS_CONF, PICO4_NO_CAMERAS_SHA, 64 * 1024),
    (PICO4_SOUND_CARD_CONF, PICO4_SOUND_CARD_SHA, 64 * 1024),
];

const MAX_WORKER_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CLIENT_BYTES: u64 = 2 * 1024 * 1024;
const INTERP_SYMLINK: &[u8] = b"/lib/ld-linux-aarch64.so.1\0";
const INTERP_CANONICAL: &[u8] = b"/usr/lib/ld-linux-aarch64.so.1\0";

const UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated user audio witness\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-audio/worker --audio-worker\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-audio\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=140s\n\
TimeoutStopSec=10s\n\
KillMode=control-group\n";

const NEGATIVE_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated user audio witness (WirePlumber withheld)\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-audio/worker --audio-worker --no-wireplumber\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-audio\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=140s\n\
TimeoutStopSec=10s\n\
KillMode=control-group\n";

const XR_COEXIST_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated user audio witness (XR coexistence)\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-audio/worker --audio-worker --xr-coexist\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-audio\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=155s\n\
TimeoutStopSec=10s\n\
KillMode=control-group\n";

const XR_COEXIST_NEGATIVE_UNIT_BYTES: &[u8] = b"\
[Unit]\n\
Description=Frico isolated user audio witness (XR coexistence, WirePlumber withheld)\n\
[Service]\n\
Type=exec\n\
ExecStart=/run/frico-audio/worker --audio-worker --no-wireplumber --xr-coexist\n\
NoNewPrivileges=yes\n\
RuntimeDirectory=frico-audio\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=yes\n\
UMask=0077\n\
LimitCORE=0\n\
RuntimeMaxSec=155s\n\
TimeoutStopSec=10s\n\
KillMode=control-group\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub client_sha: String,
    pub negative: bool,
}

impl Admission {
    pub const fn policy(&self) -> &'static str {
        if self.negative {
            NEGATIVE_POLICY
        } else {
            POLICY
        }
    }
}

pub(crate) fn verify_no_hardware_devices_in(dev_root: &Path, fail: &'static str) -> Check {
    for forbidden in ["dri", "kvm"] {
        if !fs::symlink_metadata(dev_root.join(forbidden))
            .is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
        {
            return Err(fail);
        }
    }
    let snd = dev_root.join("snd");
    match fs::symlink_metadata(&snd) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Ok(meta) if meta.is_dir() => {
            // Built-in ALSA core (CONFIG_SND_TIMER/SEQ) exposes only global timer/seq
            // nodes in devtmpfs even with zero sound cards. Refuse any card/PCM/control node.
            for entry in fs::read_dir(&snd).map_err(|_| fail)? {
                let entry = entry.map_err(|_| fail)?;
                let allowed = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| matches!(name, "timer" | "seq"));
                if !allowed {
                    return Err(fail);
                }
            }
        }
        _ => return Err(fail),
    }
    for entry in fs::read_dir(dev_root).map_err(|_| fail)? {
        let entry = entry.map_err(|_| fail)?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("video"))
        {
            return Err(fail);
        }
    }
    Ok(())
}

fn valid_dynamic_aarch64_elf(bytes: &[u8]) -> bool {
    let Some(header) = Header::decode(bytes) else {
        return false;
    };
    if header.machine != elf::EM_AARCH64
        || !matches!(header.kind, 2 | 3)
        || header.programs.stride as usize != Segment::SIZE
        || header.programs.count == 0
    {
        return false;
    }
    let Some(range) = header.programs.range(bytes.len()) else {
        return false;
    };
    let mut interp_count = 0usize;
    let mut dynamic_count = 0usize;
    let mut interp_ok = false;
    for row in bytes[range].as_chunks::<{ Segment::SIZE }>().0 {
        let Some(seg) = Segment::decode(row) else {
            return false;
        };
        if seg.kind == elf::PT_INTERP {
            interp_count += 1;
            let Some(irange) = elf::file_range(seg.offset, seg.file_size, bytes.len()) else {
                return false;
            };
            let raw = &bytes[irange];
            interp_ok = raw == INTERP_SYMLINK || raw == INTERP_CANONICAL;
        } else if seg.kind == elf::PT_DYNAMIC {
            dynamic_count += 1;
        }
    }
    interp_count == 1 && dynamic_count == 1 && interp_ok
}

fn read_audio_flag(flag: &Path, owners: (u32, u32)) -> Check<Option<bool>> {
    const FAIL: &str = "audio_input";
    let st = match fs::symlink_metadata(flag) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FAIL),
    };
    let positive = format!("{POLICY}\n");
    let negative = format!("{NEGATIVE_POLICY}\n");
    let max_len = positive.len().max(negative.len()) as u64;
    if !st.is_file()
        || (st.uid(), st.gid()) != owners
        || st.mode() & 0o7777 != 0o400
        || st.nlink() != 1
        || st.len() > max_len
    {
        return Err(FAIL);
    }
    let file = open_regular(flag).map_err(|_| FAIL)?;
    let opened = file.metadata().map_err(|_| FAIL)?;
    if (
        opened.dev(),
        opened.ino(),
        opened.mode(),
        opened.uid(),
        opened.gid(),
        opened.len(),
    ) != (st.dev(), st.ino(), st.mode(), st.uid(), st.gid(), st.len())
    {
        return Err(FAIL);
    }
    let mut data = Vec::new();
    file.take(max_len + 1)
        .read_to_end(&mut data)
        .map_err(|_| FAIL)?;
    if data == positive.as_bytes() {
        Ok(Some(false))
    } else if data == negative.as_bytes() {
        Ok(Some(true))
    } else {
        Err(FAIL)
    }
}

#[derive(Clone, Copy)]
struct ModeGates {
    user: bool,
    graphics: bool,
    xr: bool,
    combined: bool,
}

fn admit_at(
    flag: &Path,
    payload: &Path,
    owners: (u32, u32),
    gates: ModeGates,
    witness_sha: &str,
    client_pin: Option<&str>,
) -> Check<Option<Admission>> {
    let Some(negative) = read_audio_flag(flag, owners)? else {
        if client_pin.is_some() {
            return Err("audio_input");
        }
        crate::user_services::require_absent(payload).map_err(|_| "audio_input")?;
        return Ok(None);
    };
    let mode_ok = gates.user
        && if gates.combined {
            gates.graphics && gates.xr
        } else {
            !gates.graphics && !gates.xr
        };
    let pin = client_pin
        .filter(|value| mode_ok && is_hex(value, 64) && is_hex(witness_sha, 64))
        .ok_or("audio_input")?;
    let root_meta = payload.symlink_metadata().map_err(|_| "audio_payload")?;
    if !root_meta.is_dir()
        || (root_meta.uid(), root_meta.gid()) != owners
        || root_meta.mode() & 0o7777 != 0o755
    {
        return Err("audio_payload");
    }
    let mut names = Vec::new();
    for entry in payload.read_dir().map_err(|_| "audio_payload")? {
        let entry = entry.map_err(|_| "audio_payload")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "audio_payload")?;
        names.push(name);
    }
    names.sort_unstable();
    if names.as_slice() != ["spa-alsa-probe", "worker"] {
        return Err("audio_payload");
    }

    let worker_path = payload.join("worker");
    let worker_meta = worker_path
        .symlink_metadata()
        .map_err(|_| "audio_payload")?;
    if !worker_meta.is_file()
        || (worker_meta.uid(), worker_meta.gid()) != owners
        || worker_meta.mode() & 0o7777 != 0o555
        || worker_meta.nlink() != 1
        || worker_meta.len() > MAX_WORKER_BYTES
        || file_digest(&worker_path, MAX_WORKER_BYTES).map_err(|_| "audio_payload")? != witness_sha
    {
        return Err("audio_payload");
    }

    let client_path = payload.join("spa-alsa-probe");
    let client_meta = client_path
        .symlink_metadata()
        .map_err(|_| "audio_payload")?;
    if !client_meta.is_file()
        || (client_meta.uid(), client_meta.gid()) != owners
        || client_meta.mode() & 0o7777 != 0o555
        || client_meta.nlink() != 1
        || client_meta.len() > MAX_CLIENT_BYTES
    {
        return Err("audio_payload");
    }
    let client_bytes =
        crate::bounded_read_path(&client_path, MAX_CLIENT_BYTES).map_err(|_| "audio_payload")?;
    if crate::digest(&client_bytes) != pin || !valid_dynamic_aarch64_elf(&client_bytes) {
        return Err("audio_payload");
    }

    Ok(Some(Admission {
        client_sha: pin.to_owned(),
        negative,
    }))
}

pub fn admit(
    user: bool,
    graphics: bool,
    xr: bool,
    combined: bool,
    witness_sha: &str,
    client_pin: Option<&str>,
) -> Check<Option<Admission>> {
    admit_at(
        Path::new(FLAG),
        Path::new(PAYLOAD),
        (0, 0),
        ModeGates {
            user,
            graphics,
            xr,
            combined,
        },
        witness_sha,
        client_pin,
    )
}

fn create_dir_0755(path: &Path, fail: &'static str) -> Check {
    DirBuilder::new()
        .mode(0o755)
        .create(path)
        .and_then(|()| fs::set_permissions(path, Permissions::from_mode(0o755)))
        .map_err(|_| fail)
}

fn write_readonly_0444(path: &Path, data: &[u8], fail: &'static str) -> Check {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .and_then(|mut file| {
            file.write_all(data)?;
            file.set_permissions(Permissions::from_mode(0o444))
        })
        .map_err(|_| fail)
}

fn configure_at(
    runtime: &Path,
    root: &Path,
    dev_root: &Path,
    negative: bool,
    xr_coexist: bool,
) -> Check {
    const FAIL: &str = "audio_runtime";
    verify_no_hardware_devices_in(dev_root, FAIL)?;

    let user_units = runtime.join("systemd/user");
    let sockets_wants = user_units.join("sockets.target.wants");
    create_dir_0755(&sockets_wants, FAIL)?;
    symlink(PIPEWIRE_SOCKET_UNIT, sockets_wants.join("pipewire.socket")).map_err(|_| FAIL)?;

    if negative {
        symlink("/dev/null", user_units.join("wireplumber.service")).map_err(|_| FAIL)?;
    } else {
        let pw_wants = user_units.join("pipewire.service.wants");
        create_dir_0755(&pw_wants, FAIL)?;
        symlink(
            WIREPLUMBER_SERVICE_UNIT,
            pw_wants.join("wireplumber.service"),
        )
        .map_err(|_| FAIL)?;
    }

    let unit_bytes = match (negative, xr_coexist) {
        (false, false) => UNIT_BYTES,
        (true, false) => NEGATIVE_UNIT_BYTES,
        (false, true) => XR_COEXIST_UNIT_BYTES,
        (true, true) => XR_COEXIST_NEGATIVE_UNIT_BYTES,
    };
    write_readonly_0444(&user_units.join(UNIT), unit_bytes, FAIL)?;

    let dropin_dir = root.join("etc/pipewire/pipewire.conf.d");
    if !dropin_dir
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_dir())
    {
        return Err(FAIL);
    }
    write_readonly_0444(&root.join(FALLBACK_DROPIN_REL), FALLBACK_DROPIN_BYTES, FAIL)?;
    Ok(())
}

pub fn configure(runtime: &Path, root: &Path, negative: bool, xr_coexist: bool) -> Check {
    configure_at(runtime, root, Path::new("/dev"), negative, xr_coexist)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn owners() -> (u32, u32) {
        // SAFETY: geteuid/getegid take no pointers.
        unsafe { (libc::geteuid(), libc::getegid()) }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "frico-audio-admit-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_dynamic_aarch64_elf(interp: &[u8], with_dynamic: bool) -> Vec<u8> {
        let phoff = 64u64;
        let phentsize = Segment::SIZE as u16;
        let phnum = if with_dynamic { 2u16 } else { 1u16 };
        let interp_off = phoff + u64::from(phnum) * u64::from(phentsize);
        let mut buf = vec![0u8; interp_off as usize + interp.len()];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&elf::EM_AARCH64.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        // Segment 0: PT_INTERP
        let s0 = phoff as usize;
        buf[s0..s0 + 4].copy_from_slice(&elf::PT_INTERP.to_le_bytes());
        buf[s0 + 8..s0 + 16].copy_from_slice(&interp_off.to_le_bytes());
        buf[s0 + 32..s0 + 40].copy_from_slice(&(interp.len() as u64).to_le_bytes());
        buf[s0 + 40..s0 + 48].copy_from_slice(&(interp.len() as u64).to_le_bytes());

        if with_dynamic {
            let s1 = s0 + Segment::SIZE;
            buf[s1..s1 + 4].copy_from_slice(&elf::PT_DYNAMIC.to_le_bytes());
            buf[s1 + 8..s1 + 16].copy_from_slice(&interp_off.to_le_bytes());
            buf[s1 + 32..s1 + 40].copy_from_slice(&0u64.to_le_bytes());
            buf[s1 + 40..s1 + 48].copy_from_slice(&0u64.to_le_bytes());
        }

        buf[interp_off as usize..].copy_from_slice(interp);
        buf
    }

    #[test]
    fn unit_definitions_preserve_isolation_and_stock_services() {
        let pos = std::str::from_utf8(UNIT_BYTES).unwrap();
        let neg = std::str::from_utf8(NEGATIVE_UNIT_BYTES).unwrap();
        assert!(pos.contains("ExecStart=/run/frico-audio/worker --audio-worker\n"));
        assert!(pos.contains("NoNewPrivileges=yes\n"));
        assert!(pos.contains("RuntimeDirectory=frico-audio\n"));
        assert!(pos.contains("RuntimeDirectoryMode=0700\n"));
        assert!(pos.contains("KillMode=control-group\n"));
        assert!(!pos.contains("User="));
        assert!(!pos.contains("/run/frico-gfx"));
        assert!(!pos.contains("/run/frico-xr"));

        assert!(
            neg.contains("ExecStart=/run/frico-audio/worker --audio-worker --no-wireplumber\n")
        );
        assert!(neg.contains("NoNewPrivileges=yes\n"));
        assert!(pos.contains("RuntimeMaxSec=140s\n"));
        assert!(neg.contains("RuntimeMaxSec=140s\n"));

        let c_pos = std::str::from_utf8(XR_COEXIST_UNIT_BYTES).unwrap();
        let c_neg = std::str::from_utf8(XR_COEXIST_NEGATIVE_UNIT_BYTES).unwrap();
        assert!(c_pos.contains("ExecStart=/run/frico-audio/worker --audio-worker --xr-coexist\n"));
        assert!(c_pos.contains("RuntimeMaxSec=155s\n"));
        assert!(c_neg.contains(
            "ExecStart=/run/frico-audio/worker --audio-worker --no-wireplumber --xr-coexist\n"
        ));
        assert!(c_neg.contains("RuntimeMaxSec=155s\n"));
        assert!(!c_pos.contains("/run/frico-gfx"));
        assert!(!c_pos.contains("/run/frico-xr"));

        let dropin = std::str::from_utf8(FALLBACK_DROPIN_BYTES).unwrap();
        assert!(dropin.contains("libpipewire-module-fallback-sink"));
    }

    #[test]
    fn admission_enforces_mutual_exclusion_pins_elf_and_mode_flag() {
        let dir = temp_dir("admit");
        let me = owners();
        let flag = dir.join("boot-user-audio");
        let payload = dir.join("user-audio");
        fs::create_dir(&payload).unwrap();
        fs::set_permissions(&payload, Permissions::from_mode(0o755)).unwrap();

        let worker_bytes = b"synthetic-witness-bytes";
        let worker_sha = crate::digest(worker_bytes);
        let client_bytes = make_dynamic_aarch64_elf(INTERP_SYMLINK, true);
        let client_sha = crate::digest(&client_bytes);

        fs::write(payload.join("worker"), worker_bytes).unwrap();
        fs::set_permissions(payload.join("worker"), Permissions::from_mode(0o555)).unwrap();
        fs::write(payload.join("spa-alsa-probe"), &client_bytes).unwrap();
        fs::set_permissions(
            payload.join("spa-alsa-probe"),
            Permissions::from_mode(0o555),
        )
        .unwrap();

        fs::write(&flag, format!("{POLICY}\n")).unwrap();
        fs::set_permissions(&flag, Permissions::from_mode(0o400)).unwrap();

        let user_only = ModeGates {
            user: true,
            graphics: false,
            xr: false,
            combined: false,
        };
        assert_eq!(
            admit_at(
                &flag,
                &payload,
                me,
                user_only,
                &worker_sha,
                Some(&client_sha)
            ),
            Ok(Some(Admission {
                client_sha: client_sha.clone(),
                negative: false
            }))
        );

        // Mutually exclusive with graphics and XR unless explicit combined flag is set.
        for bad_gates in [
            ModeGates {
                user: false,
                graphics: false,
                xr: false,
                combined: false,
            },
            ModeGates {
                user: true,
                graphics: true,
                xr: false,
                combined: false,
            },
            ModeGates {
                user: true,
                graphics: false,
                xr: true,
                combined: false,
            },
            ModeGates {
                user: true,
                graphics: true,
                xr: true,
                combined: false,
            },
            ModeGates {
                user: false,
                graphics: true,
                xr: true,
                combined: true,
            },
            ModeGates {
                user: true,
                graphics: false,
                xr: true,
                combined: true,
            },
            ModeGates {
                user: true,
                graphics: true,
                xr: false,
                combined: true,
            },
            ModeGates {
                user: true,
                graphics: false,
                xr: false,
                combined: true,
            },
        ] {
            assert_eq!(
                admit_at(
                    &flag,
                    &payload,
                    me,
                    bad_gates,
                    &worker_sha,
                    Some(&client_sha)
                ),
                Err("audio_input")
            );
        }

        // Explicit combined flag admits audio alongside user+graphics+xr.
        let combined_gates = ModeGates {
            user: true,
            graphics: true,
            xr: true,
            combined: true,
        };
        assert_eq!(
            admit_at(
                &flag,
                &payload,
                me,
                combined_gates,
                &worker_sha,
                Some(&client_sha)
            ),
            Ok(Some(Admission {
                client_sha: client_sha.clone(),
                negative: false
            }))
        );

        // Negative mode flag accepted cleanly (both standalone and combined).
        fs::set_permissions(&flag, Permissions::from_mode(0o600)).unwrap();
        fs::write(&flag, format!("{NEGATIVE_POLICY}\n")).unwrap();
        fs::set_permissions(&flag, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            admit_at(
                &flag,
                &payload,
                me,
                user_only,
                &worker_sha,
                Some(&client_sha)
            ),
            Ok(Some(Admission {
                client_sha: client_sha.clone(),
                negative: true
            }))
        );
        assert_eq!(
            admit_at(
                &flag,
                &payload,
                me,
                combined_gates,
                &worker_sha,
                Some(&client_sha)
            ),
            Ok(Some(Admission {
                client_sha: client_sha.clone(),
                negative: true
            }))
        );

        // Non-dynamic or wrong-interp ELF refused even with matching SHA.
        let bad_elf = make_dynamic_aarch64_elf(b"/tmp/fake-ld.so\0", true);
        let bad_sha = crate::digest(&bad_elf);
        fs::set_permissions(
            payload.join("spa-alsa-probe"),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::write(payload.join("spa-alsa-probe"), &bad_elf).unwrap();
        fs::set_permissions(
            payload.join("spa-alsa-probe"),
            Permissions::from_mode(0o555),
        )
        .unwrap();
        assert_eq!(
            admit_at(&flag, &payload, me, user_only, &worker_sha, Some(&bad_sha)),
            Err("audio_payload")
        );

        // Restore valid client and reject stray extra payload entry.
        fs::set_permissions(
            payload.join("spa-alsa-probe"),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::write(payload.join("spa-alsa-probe"), &client_bytes).unwrap();
        fs::set_permissions(
            payload.join("spa-alsa-probe"),
            Permissions::from_mode(0o555),
        )
        .unwrap();
        fs::write(payload.join("extra"), b"x").unwrap();
        assert_eq!(
            admit_at(
                &flag,
                &payload,
                me,
                user_only,
                &worker_sha,
                Some(&client_sha)
            ),
            Err("audio_payload")
        );
        fs::remove_file(payload.join("extra")).unwrap();

        // Absent flag with stray payload or pin fails closed.
        fs::set_permissions(&flag, Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&flag).unwrap();
        assert_eq!(
            admit_at(&flag, &payload, me, user_only, &worker_sha, None),
            Err("audio_input")
        );
        fs::set_permissions(payload.join("worker"), Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(
            payload.join("spa-alsa-probe"),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::remove_dir_all(&payload).unwrap();
        assert_eq!(
            admit_at(
                &flag,
                &payload,
                me,
                user_only,
                &worker_sha,
                Some(&client_sha)
            ),
            Err("audio_input")
        );
        assert_eq!(
            admit_at(&flag, &payload, me, user_only, &worker_sha, None),
            Ok(None)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn configure_stages_expected_wants_mask_unit_and_dropin_and_refuses_devices() {
        let dir = temp_dir("cfg");
        let rt_pos = dir.join("rt-pos");
        let root_pos = dir.join("root-pos");
        let dev = dir.join("dev");
        fs::create_dir_all(rt_pos.join("systemd/user")).unwrap();
        fs::create_dir_all(root_pos.join("etc/pipewire/pipewire.conf.d")).unwrap();
        fs::create_dir_all(&dev).unwrap();

        assert_eq!(configure_at(&rt_pos, &root_pos, &dev, false, false), Ok(()));
        assert_eq!(
            fs::read(rt_pos.join("systemd/user").join(UNIT)).unwrap(),
            UNIT_BYTES
        );
        assert_eq!(
            fs::read_link(rt_pos.join("systemd/user/sockets.target.wants/pipewire.socket"))
                .unwrap(),
            Path::new(PIPEWIRE_SOCKET_UNIT)
        );
        assert_eq!(
            fs::read_link(rt_pos.join("systemd/user/pipewire.service.wants/wireplumber.service"))
                .unwrap(),
            Path::new(WIREPLUMBER_SERVICE_UNIT)
        );
        assert_eq!(
            fs::read(root_pos.join(FALLBACK_DROPIN_REL)).unwrap(),
            FALLBACK_DROPIN_BYTES
        );
        assert_eq!(
            fs::symlink_metadata(root_pos.join(FALLBACK_DROPIN_REL))
                .unwrap()
                .mode()
                & 0o7777,
            0o444
        );
        // Re-running fails closed because drop-in creation is exclusive.
        assert_eq!(
            configure_at(&rt_pos, &root_pos, &dev, false, false),
            Err("audio_runtime")
        );

        // Negative mode masks wireplumber.service and omits pipewire.service.wants.
        let rt_neg = dir.join("rt-neg");
        let root_neg = dir.join("root-neg");
        fs::create_dir_all(rt_neg.join("systemd/user")).unwrap();
        fs::create_dir_all(root_neg.join("etc/pipewire/pipewire.conf.d")).unwrap();
        assert_eq!(configure_at(&rt_neg, &root_neg, &dev, true, false), Ok(()));
        assert_eq!(
            fs::read(rt_neg.join("systemd/user").join(UNIT)).unwrap(),
            NEGATIVE_UNIT_BYTES
        );
        assert_eq!(
            fs::read_link(rt_neg.join("systemd/user/wireplumber.service")).unwrap(),
            Path::new("/dev/null")
        );
        assert!(!rt_neg.join("systemd/user/pipewire.service.wants").exists());

        // Combined XR-coexistence mode stages --xr-coexist units cleanly.
        for (neg, want_bytes) in [
            (false, XR_COEXIST_UNIT_BYTES),
            (true, XR_COEXIST_NEGATIVE_UNIT_BYTES),
        ] {
            let rt_b = dir.join(format!("rt-b-{neg}"));
            let root_b = dir.join(format!("root-b-{neg}"));
            fs::create_dir_all(rt_b.join("systemd/user")).unwrap();
            fs::create_dir_all(root_b.join("etc/pipewire/pipewire.conf.d")).unwrap();
            assert_eq!(configure_at(&rt_b, &root_b, &dev, neg, true), Ok(()));
            assert_eq!(
                fs::read(rt_b.join("systemd/user").join(UNIT)).unwrap(),
                want_bytes
            );
        }

        // Built-in ALSA global timer/seq without sound cards is permitted.
        let dev_timer = dir.join("dev-timer");
        let rt_timer = dir.join("rt-timer");
        let root_timer = dir.join("root-timer");
        fs::create_dir_all(dev_timer.join("snd")).unwrap();
        fs::write(dev_timer.join("snd/timer"), b"").unwrap();
        fs::write(dev_timer.join("snd/seq"), b"").unwrap();
        fs::create_dir_all(rt_timer.join("systemd/user")).unwrap();
        fs::create_dir_all(root_timer.join("etc/pipewire/pipewire.conf.d")).unwrap();
        assert_eq!(
            configure_at(&rt_timer, &root_timer, &dev_timer, false, false),
            Ok(())
        );

        // Hardware device presence (including ALSA card/PCM/control nodes) fails closed.
        for bad in ["snd/controlC0", "snd/pcmC0D0p", "dri", "kvm", "video0"] {
            let tag = bad.replace('/', "-");
            let dev_bad = dir.join(format!("dev-{tag}"));
            let rt_bad = dir.join(format!("rt-{tag}"));
            let root_bad = dir.join(format!("root-{tag}"));
            fs::create_dir_all(&dev_bad).unwrap();
            fs::create_dir_all(rt_bad.join("systemd/user")).unwrap();
            fs::create_dir_all(root_bad.join("etc/pipewire/pipewire.conf.d")).unwrap();
            let bad_path = dev_bad.join(bad);
            if let Some(parent) = bad_path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&bad_path, b"").unwrap();
            assert_eq!(
                configure_at(&rt_bad, &root_bad, &dev_bad, false, false),
                Err("audio_runtime")
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

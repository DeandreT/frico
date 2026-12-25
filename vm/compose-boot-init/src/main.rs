// SPDX-License-Identifier: MIT

use std::convert::Infallible;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use compose_boot_init::*;

// The existing noexec crate retains its original source and build. Reuse
// its bounded tree/index reader and the common ELF records without adopting
// either crate's command-line entry point, features, or execution policy.
#[allow(dead_code)]
#[path = "../../../rust/artifact-integrity/src/elf.rs"]
mod elf;
mod inventory;
mod loader;
mod mounts;
mod pins;
mod session_disk;
#[path = "../../compose-init/src/tree.rs"]
mod tree;

const BUILD_PINS: &str = include_str!(env!("FRICO_COMPOSE_BOOT_PINS"));
const _: () = assert!(
    pins::valid_const(BUILD_PINS.as_bytes()),
    "FRICO_COMPOSE_BOOT_PINS must match foss-compose-boot-v1 4-line contract"
);
const TARGET_UNIT: &str = "\
[Unit]
Description=Frico curated FOSS composed boot
DefaultDependencies=no
AllowIsolate=yes
Requires=frico-compose-witness.service
After=frico-compose-witness.service
";
const WITNESS_UNIT: &str = "\
[Unit]
Description=Frico composed boot witness
DefaultDependencies=no
SuccessAction=poweroff-force
FailureAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/run/frico-compose/witness
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TimeoutStartSec=20s
";
const SERVICES_TARGET_UNIT: &str = "\
[Unit]
Description=Frico curated FOSS composed boot services
DefaultDependencies=no
AllowIsolate=yes
Wants=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service
Requires=frico-compose-witness.service
After=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service frico-compose-witness.service
";
const USER_SERVICES_TARGET_UNIT: &str = "\
[Unit]
Description=Frico curated FOSS composed boot user services
DefaultDependencies=no
AllowIsolate=yes
Wants=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
Requires=frico-compose-witness.service
After=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service frico-compose-witness.service
";
const JOURNALD_SOCKET_UNIT: &str = "\
[Unit]
Description=Journal Socket
DefaultDependencies=no
IgnoreOnIsolate=yes
[Socket]
ListenDatagram=/run/systemd/journal/socket
ListenStream=/run/systemd/journal/stdout
PassCredentials=yes
PassSecurity=yes
Service=systemd-journald.service
SocketMode=0666
";
const JOURNALD_SERVICE_UNIT: &str = "\
[Unit]
Description=Journal Service
DefaultDependencies=no
IgnoreOnIsolate=yes
Requires=systemd-journald.socket
After=systemd-journald.socket
[Service]
Type=notify
Sockets=systemd-journald.socket
ExecStart=/usr/lib/systemd/systemd-journald
RuntimeDirectory=systemd/journal
RuntimeDirectoryPreserve=yes
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_SYSLOG CAP_AUDIT_CONTROL CAP_AUDIT_READ CAP_CHOWN CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETUID CAP_SETGID CAP_MAC_OVERRIDE
DeviceAllow=char-* rw
IPAddressDeny=any
LockPersonality=yes
MemoryDenyWriteExecute=yes
NoNewPrivileges=yes
ProtectClock=yes
ProtectSystem=strict
ReadWritePaths=/run
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
StandardOutput=null
StandardError=null
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
TimeoutStartSec=30s
Restart=no
";
const SYSUSERS_UNIT: &str = "\
[Unit]
Description=Create System Users
DefaultDependencies=no
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/systemd-sysusers
TimeoutStartSec=30s
";
const LDCONFIG_UNIT: &str = "\
[Unit]
Description=Build Private RAM Linker Cache
DefaultDependencies=no
[Service]
Type=oneshot
RemainAfterExit=yes
ProtectSystem=strict
ReadWritePaths=/run/frico-compose/cache
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
IPAddressDeny=any
ExecStart=/usr/bin/ldconfig -i -X -C /run/frico-compose/cache/ld.so.cache
TimeoutStartSec=30s
";
const DBUS_SOCKET_UNIT: &str = "\
[Unit]
Description=D-Bus System Message Bus Socket
DefaultDependencies=no
Requires=systemd-sysusers.service
After=systemd-sysusers.service
[Socket]
ListenStream=/run/dbus/system_bus_socket
Service=dbus-broker.service
";
const DBUS_BROKER_UNIT: &str = "\
[Unit]
Description=D-Bus System Message Bus
DefaultDependencies=no
Requires=dbus.socket systemd-journald.socket systemd-sysusers.service
After=dbus.socket systemd-journald.socket systemd-sysusers.service
[Service]
Type=notify-reload
Sockets=dbus.socket
OOMScoreAdjust=-900
LimitNOFILE=16384
ProtectSystem=full
PrivateTmp=true
PrivateDevices=true
ExecStart=/usr/bin/dbus-broker-launch --scope system --audit
TimeoutStartSec=30s
";
const LOGIND_UNIT: &str = "\
[Unit]
Description=User Login Management
DefaultDependencies=no
Requires=dbus.socket dbus.service systemd-sysusers.service
After=dbus.socket dbus.service systemd-sysusers.service
[Service]
BusName=org.freedesktop.login1
Type=notify-reload
ExecStart=/usr/lib/systemd/systemd-logind
RuntimeDirectory=systemd/sessions systemd/seats systemd/users systemd/inhibit systemd/shutdown
RuntimeDirectoryPreserve=yes
StateDirectory=systemd/linger
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_MAC_ADMIN CAP_AUDIT_CONTROL CAP_CHOWN CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_FOWNER CAP_SYS_TTY_CONFIG CAP_LINUX_IMMUTABLE
IPAddressDeny=any
LockPersonality=yes
MemoryDenyWriteExecute=yes
NoNewPrivileges=yes
PrivateTmp=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHome=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectSystem=strict
ReadWritePaths=/etc /run
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
TimeoutStartSec=30s
Restart=no
";
const SERVICES_WITNESS_UNIT: &str = "\
[Unit]
Description=Frico composed boot services witness
DefaultDependencies=no
Wants=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service
After=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service
SuccessAction=poweroff-force
FailureAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/run/frico-compose/witness
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TimeoutStartSec=60s
";

const USER_SERVICES_WITNESS_UNIT: &str = "\
[Unit]
Description=Frico composed boot user services witness
DefaultDependencies=no
Wants=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
After=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
SuccessAction=poweroff-force
FailureAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/run/frico-compose/witness
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TimeoutStartSec=180s
";

const USER_XR_WITNESS_UNIT: &str = "\
[Unit]
Description=Frico composed boot user XR witness
DefaultDependencies=no
Wants=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
After=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
SuccessAction=poweroff-force
FailureAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/run/frico-compose/witness
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TimeoutStartSec=280s
";

const USER_XR_AUDIO_WITNESS_UNIT: &str = "\
[Unit]
Description=Frico composed boot user XR + audio witness
DefaultDependencies=no
Wants=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
After=systemd-journald.socket systemd-journald.service systemd-sysusers.service frico-compose-ldconfig.service dbus.socket dbus.service systemd-logind.service user@1000.service
SuccessAction=poweroff-force
FailureAction=poweroff-force
[Service]
Type=oneshot
ExecStart=/run/frico-compose/witness
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TimeoutStartSec=340s
";

fn same_directory(a: &Path, b: &Path) -> Check {
    let a = fs::symlink_metadata(a).map_err(|_| "system_metadata")?;
    let b = fs::symlink_metadata(b).map_err(|_| "system_metadata")?;
    same_dir(&a, &b).then_some(()).ok_or("system_metadata")
}

fn write_runtime(relative: &str, data: &[u8], mode: u32) -> Check {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(Path::new(mounts::runtime_path()).join(relative))
        .and_then(|mut file| file.write_all(data))
        .map_err(|_| "stage_runtime")
}

fn stage_units(services: bool, user: bool, xr: bool, combined_audio: bool) -> Check {
    if !services {
        write_runtime(
            "systemd/system/frico-compose-boot.target",
            TARGET_UNIT.as_bytes(),
            0o400,
        )?;
        return write_runtime(
            "systemd/system/frico-compose-witness.service",
            WITNESS_UNIT.as_bytes(),
            0o400,
        );
    }
    let (target, witness) = if combined_audio {
        (USER_SERVICES_TARGET_UNIT, USER_XR_AUDIO_WITNESS_UNIT)
    } else if xr {
        (USER_SERVICES_TARGET_UNIT, USER_XR_WITNESS_UNIT)
    } else if user {
        (USER_SERVICES_TARGET_UNIT, USER_SERVICES_WITNESS_UNIT)
    } else {
        (SERVICES_TARGET_UNIT, SERVICES_WITNESS_UNIT)
    };
    for (name, body) in [
        ("frico-compose-boot.target", target),
        ("systemd-journald.socket", JOURNALD_SOCKET_UNIT),
        ("systemd-journald.service", JOURNALD_SERVICE_UNIT),
        ("systemd-sysusers.service", SYSUSERS_UNIT),
        ("frico-compose-ldconfig.service", LDCONFIG_UNIT),
        ("dbus.socket", DBUS_SOCKET_UNIT),
        ("dbus-broker.service", DBUS_BROKER_UNIT),
        ("systemd-logind.service", LOGIND_UNIT),
        ("frico-compose-witness.service", witness),
    ] {
        write_runtime(&format!("systemd/system/{name}"), body.as_bytes(), 0o400)?;
    }
    symlink(
        "dbus-broker.service",
        Path::new(mounts::runtime_path()).join("systemd/system/dbus.service"),
    )
    .map_err(|_| "stage_runtime")?;
    if user {
        user_services::stage(Path::new(mounts::runtime_path()))?;
    }
    Ok(())
}

fn boot(nonce: &mut Option<String>) -> Check<Infallible> {
    mounts::configure()?;
    session_disk::verify_profile()?;
    let services = read_services_flag(Path::new(SERVICES_FLAG), (0, 0))?;
    let user = user_services::read_flag(Path::new(USER_SERVICES_FLAG), (0, 0))?;
    if user && !services {
        return Err("user_services_input");
    }
    let combined_audio = av::read_flag(Path::new(av::FLAG), (0, 0))?;
    let graphics_manifest =
        graphics::admit(user, option_env!("FRICO_USER_GRAPHICS_MANIFEST_SHA256"))?;
    let xr_manifest = xr::admit(
        user,
        graphics_manifest.is_some(),
        option_env!("FRICO_USER_XR_MANIFEST_SHA256"),
    )?;
    let payload = if user {
        Some(user_services::load_payload(
            Path::new(USER_SERVICES_PAYLOAD),
            (0, 0),
        )?)
    } else {
        user_services::require_absent(Path::new(USER_SERVICES_PAYLOAD))?;
        None
    };
    let pins = pins::Pins::parse(BUILD_PINS)?;
    let audio_admission = audio::admit(
        user,
        graphics_manifest.is_some(),
        xr_manifest.is_some(),
        combined_audio,
        pins.witness,
        option_env!("FRICO_USER_AUDIO_CLIENT_SHA256"),
    )?;
    av::validate_admission(
        combined_audio,
        user,
        graphics_manifest.is_some(),
        xr_manifest.is_some(),
        audio_admission.is_some(),
    )?;
    if session_disk::ENABLED && !combined_audio {
        return Err("session_disk_profile");
    }
    let witness = bounded_read("/boot-witness", pins::MAX_EXEC).map_err(|_| "witness_input")?;
    if digest(&witness) != pins.witness {
        return Err("witness_pin");
    }
    let image = elf::Header::decode(&witness).ok_or("witness_input")?;
    if image.machine != elf::EM_AARCH64
        || !matches!(image.kind, 2 | 3)
        || witness
            .get(image.programs.range(witness.len()).ok_or("witness_input")?)
            .filter(|_| {
                image.programs.stride as usize == elf::Segment::SIZE && image.programs.count > 0
            })
            .is_none_or(|table| {
                table
                    .as_chunks::<{ elf::Segment::SIZE }>()
                    .0
                    .iter()
                    .any(|row| {
                        elf::Segment::decode(row).is_none_or(|segment| {
                            segment.kind == elf::PT_INTERP || segment.kind == elf::PT_DYNAMIC
                        })
                    })
            })
    {
        return Err("witness_input");
    }
    mounts::lower(&pins)?;
    inventory::verify()?;
    loader::verify(services)?;
    let nonce = match nonce {
        Some(nonce) => nonce,
        None => {
            let audio = audio_admission.as_ref().ok_or("session_disk_profile")?;
            nonce.insert(session_disk::receive_nonce(&pins, audio.negative)?)
        }
    };
    let context = pins.context(nonce);
    mounts::runtime(services)?;
    write_runtime("frico-compose/witness", &witness, 0o500)?;
    let mut context_record = if user {
        format!("{nonce}\n{context}\n{SERVICES_POLICY}\n{USER_SERVICES_POLICY}\n")
    } else if services {
        format!("{nonce}\n{context}\n{SERVICES_POLICY}\n")
    } else {
        format!("{nonce}\n{context}\n")
    };
    if let Some(manifest) = &graphics_manifest {
        use std::fmt::Write as _;
        writeln!(context_record, "{} {manifest}", graphics::POLICY)
            .map_err(|_| "graphics_input")?;
    }
    if let Some(manifest) = &xr_manifest {
        use std::fmt::Write as _;
        writeln!(context_record, "{} {manifest}", xr::POLICY).map_err(|_| "xr_input")?;
    }
    if let Some(ref admitted) = audio_admission {
        use std::fmt::Write as _;
        writeln!(
            context_record,
            "{} {}",
            admitted.policy(),
            admitted.client_sha
        )
        .map_err(|_| "audio_input")?;
    }
    if combined_audio {
        use std::fmt::Write as _;
        writeln!(context_record, "{}", av::POLICY).map_err(|_| "av_input")?;
    }
    write_runtime("frico-compose/context", context_record.as_bytes(), 0o400)?;
    stage_units(services, user, xr_manifest.is_some(), combined_audio)?;
    mounts::writable_root()?;
    if let Some(payload) = payload.as_deref() {
        user_services::materialize(Path::new(mounts::ROOT), payload)?;
        user_services::stage_account(Path::new(mounts::ROOT))?;
    }
    if graphics_manifest.is_some() {
        let coexist = if combined_audio {
            graphics::Coexist::XrAudio
        } else if xr_manifest.is_some() {
            graphics::Coexist::Xr
        } else {
            graphics::Coexist::None
        };
        graphics::configure(
            Path::new(mounts::runtime_path()),
            Path::new(mounts::ROOT),
            coexist,
        )?;
        mounts::graphics()?;
    }
    if xr_manifest.is_some() {
        xr::configure(Path::new(mounts::runtime_path()), combined_audio)?;
        mounts::xr()?;
    }
    if let Some(ref admitted) = audio_admission {
        audio::configure(
            Path::new(mounts::runtime_path()),
            Path::new(mounts::ROOT),
            admitted.negative,
            combined_audio,
        )?;
        mounts::audio()?;
    }
    inspect_fs(c"/sysroot", 0x794c_7630, false, false)?;
    mounts::switch_root()?;
    emit(nonce, "handoff", &context).map_err(|_| "console")?;
    let _error = Command::new(SYSTEMD)
        .arg(format!("--unit={TARGET}"))
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("SYSTEMD_UNIT_PATH", "/run/systemd/system")
        .env("SYSTEMD_GENERATOR_PATH", "/run/frico-compose/empty")
        .env(
            "SYSTEMD_ENVIRONMENT_GENERATOR_PATH",
            "/run/frico-compose/empty",
        )
        .env("SYSTEMD_LOG_TARGET", "console")
        .exec();
    Err("systemd_exec")
}

fn main() -> ExitCode {
    // SAFETY: geteuid has no arguments.
    if !cfg!(target_arch = "aarch64") || std::process::id() != 1 || unsafe { libc::geteuid() } != 0
    {
        return ExitCode::FAILURE;
    }
    let mut nonce = if session_disk::ENABLED {
        Ok(None)
    } else {
        read_nonce().map(Some)
    };
    if let Err(reason) = mounts::guest() {
        let _ = emit(nonce_label(&nonce), "fail", reason);
        loop {
            std::thread::park();
        }
    }
    let Err(reason) = nonce.as_mut().map_err(|reason| *reason).and_then(boot);
    let _ = emit(nonce_label(&nonce), "fail", reason);
    mounts::poweroff()
}

fn nonce_label(nonce: &Check<Option<String>>) -> &str {
    nonce
        .as_ref()
        .ok()
        .and_then(Option::as_deref)
        .unwrap_or("00000000000000000000000000000000")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_units_preserve_standalone_and_bound_combined_under_host_ceiling() {
        assert!(USER_SERVICES_WITNESS_UNIT.contains("TimeoutStartSec=180s\n"));
        assert!(USER_XR_WITNESS_UNIT.contains("TimeoutStartSec=280s\n"));
        assert!(USER_XR_AUDIO_WITNESS_UNIT.contains("TimeoutStartSec=340s\n"));
    }
}

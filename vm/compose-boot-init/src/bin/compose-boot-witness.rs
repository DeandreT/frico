// SPDX-License-Identifier: MIT

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use compose_boot_init::*;

const BACKING: &str = "/run/frico-compose/backing";
const OVERLAY_MAGIC: u64 = 0x794c_7630;
const BTRFS_MAGIC: u64 = 0x9123_683e;
const TMPFS_MAGIC: u64 = libc::TMPFS_MAGIC as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode<'a> {
    Minimal,
    Services,
    UserServices,
    Graphics(&'a str),
    UserXr(&'a str, &'a str),
    UserAudio {
        client_sha: &'a str,
        negative: bool,
    },
    UserXrAudio {
        graphics_manifest: &'a str,
        xr_manifest: &'a str,
        audio_client_sha: &'a str,
        audio_negative: bool,
    },
}

fn parse_graphics_worker_args<I>(mut args: I) -> Option<graphics::Coexist>
where
    I: Iterator<Item = std::ffi::OsString>,
{
    match args.next() {
        None => Some(graphics::Coexist::None),
        Some(flag) if flag == "--xr-coexist" && args.next().is_none() => {
            Some(graphics::Coexist::Xr)
        }
        Some(flag) if flag == "--xr-audio-coexist" && args.next().is_none() => {
            Some(graphics::Coexist::XrAudio)
        }
        _ => None,
    }
}

fn parse_audio_worker_args<I>(mut args: I) -> Option<(bool, bool)>
where
    I: Iterator<Item = std::ffi::OsString>,
{
    let first = args.next();
    let second = args.next();
    if args.next().is_some() {
        return None;
    }
    match (first.as_deref(), second.as_deref()) {
        (None, None) => Some((false, false)),
        (Some(a), None) if a == "--no-wireplumber" => Some((true, false)),
        (Some(a), None) if a == "--xr-coexist" => Some((false, true)),
        (Some(a), Some(b)) if a == "--no-wireplumber" && b == "--xr-coexist" => Some((true, true)),
        _ => None,
    }
}

fn context(bytes: &[u8]) -> Check<(&str, &str, Mode<'_>)> {
    let text = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .ok_or("witness_context")?;
    let mut lines = text.split('\n');
    let nonce = lines.next().ok_or("witness_context")?;
    let digest = lines.next().ok_or("witness_context")?;
    if !is_hex(nonce, 32) || !is_hex(digest, 64) {
        return Err("witness_context");
    }
    let mode = match (lines.next(), lines.next(), lines.next()) {
        (None, _, _) => Mode::Minimal,
        (Some(SERVICES_POLICY), None, _) => Mode::Services,
        (Some(SERVICES_POLICY), Some(USER_SERVICES_POLICY), None) => Mode::UserServices,
        (Some(SERVICES_POLICY), Some(USER_SERVICES_POLICY), Some(record)) => {
            let (mode, pin) = record.split_once(' ').ok_or("witness_context")?;
            if !is_hex(pin, 64) {
                return Err("witness_context");
            }
            if mode == graphics::POLICY {
                match lines.next() {
                    None => Mode::Graphics(pin),
                    Some(xr_record) => {
                        let (xr_mode, xr_manifest) =
                            xr_record.split_once(' ').ok_or("witness_context")?;
                        if xr_mode != xr::POLICY || !is_hex(xr_manifest, 64) {
                            return Err("witness_context");
                        }
                        match lines.next() {
                            None => Mode::UserXr(pin, xr_manifest),
                            Some(audio_record) => {
                                let (audio_mode, audio_pin) =
                                    audio_record.split_once(' ').ok_or("witness_context")?;
                                if (audio_mode != audio::POLICY
                                    && audio_mode != audio::NEGATIVE_POLICY)
                                    || !is_hex(audio_pin, 64)
                                    || lines.next() != Some(av::POLICY)
                                    || lines.next().is_some()
                                {
                                    return Err("witness_context");
                                }
                                Mode::UserXrAudio {
                                    graphics_manifest: pin,
                                    xr_manifest,
                                    audio_client_sha: audio_pin,
                                    audio_negative: audio_mode == audio::NEGATIVE_POLICY,
                                }
                            }
                        }
                    }
                }
            } else if mode == audio::POLICY || mode == audio::NEGATIVE_POLICY {
                if lines.next().is_some() {
                    return Err("witness_context");
                }
                Mode::UserAudio {
                    client_sha: pin,
                    negative: mode == audio::NEGATIVE_POLICY,
                }
            } else {
                return Err("witness_context");
            }
        }
        _ => return Err("witness_context"),
    };
    Ok((nonce, digest, mode))
}

fn witness(nonce: &str) -> Check {
    // SAFETY: getppid and geteuid have no pointer arguments.
    if !cfg!(target_arch = "aarch64")
        || unsafe { libc::getppid() } != 1
        || unsafe { libc::geteuid() } != 0
    {
        return Err("witness_not_systemd_service");
    }
    verify_process_exe(1, SYSTEMD, SYSTEMD_SHA, "witness_pid1")?;
    inspect_fs(c"/", OVERLAY_MAGIC, false, false)?;
    inspect_fs(
        c"/run/frico-compose/backing/system",
        BTRFS_MAGIC,
        true,
        true,
    )?;
    // The target is a bind of initramfs rather than a particular fs type.
    let target_flags = inspect_fs(
        c"/run/frico-compose/backing/target",
        TMPFS_MAGIC,
        true,
        true,
    )
    .or_else(|_| {
        inspect_fs(
            c"/run/frico-compose/backing/target",
            0x8584_58f6,
            true,
            true,
        )
    });
    target_flags?;
    inspect_fs(
        c"/run/frico-compose/backing/merged",
        OVERLAY_MAGIC,
        true,
        true,
    )?;
    inspect_fs(c"/run/frico-compose/backing/ram", TMPFS_MAGIC, false, true)?;
    for root in ["/", "/run/frico-compose/backing/target"] {
        let witness_path = Path::new(root).join(TARGET_FILE);
        let parent = TARGET_FILE.rsplit_once('/').ok_or("target_witness")?.0;
        if !only_directories(Path::new(root), parent)
            || file_digest(witness_path, 1024 * 1024).map_err(|_| "target_witness")?
                != TARGET_FILE_SHA
        {
            return Err("target_witness");
        }
    }
    let path = Path::new("/").join(WRITE_PROBE);
    let upper = format!("{BACKING}/ram/upper/{WRITE_PROBE}");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(nonce.as_bytes()))
        .map_err(|_| "witness_ram_write")?;
    if bounded_read(&upper, 32).map_err(|_| "witness_ram_write")? != nonce.as_bytes() {
        return Err("witness_ram_write");
    }
    for layer in ["system", "target", "merged"] {
        if !fs::symlink_metadata(format!("{BACKING}/{layer}/{WRITE_PROBE}"))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err("witness_lower_write");
        }
    }
    fs::remove_file(path).map_err(|_| "witness_ram_write")
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if let Some(role) = args.next() {
        if role == "--graphics-worker" {
            let Some(coexist) = parse_graphics_worker_args(args) else {
                return ExitCode::FAILURE;
            };
            return match graphics::worker(coexist) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        if role == "--audio-worker" {
            let Some((negative, xr_coexist)) = parse_audio_worker_args(args) else {
                return ExitCode::FAILURE;
            };
            return match audio::worker(negative, xr_coexist) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        return ExitCode::FAILURE;
    }
    let raw = bounded_read("/run/frico-compose/context", 640);
    let result = raw
        .as_deref()
        .map_err(|_| "witness_context")
        .and_then(context);
    let outcome = match result {
        Ok((nonce, digest, mode)) => match witness(nonce)
            .and_then(|()| {
                if mode == Mode::Minimal {
                    Ok(())
                } else {
                    services::verify_all()
                }
            })
            .and_then(|()| {
                if matches!(
                    mode,
                    Mode::UserServices
                        | Mode::Graphics(_)
                        | Mode::UserXr(_, _)
                        | Mode::UserAudio { .. }
                        | Mode::UserXrAudio { .. }
                ) {
                    user_services::verify_all()
                } else {
                    Ok(())
                }
            }) {
            Ok(()) => {
                let services_digest = services_digest(digest);
                let emitted = match mode {
                    Mode::Minimal => Ok(()),
                    Mode::Services => emit(nonce, "services", &services_digest),
                    Mode::UserServices
                    | Mode::Graphics(_)
                    | Mode::UserXr(_, _)
                    | Mode::UserAudio { .. }
                    | Mode::UserXrAudio { .. } => emit(nonce, "services", &services_digest)
                        .and_then(|()| {
                            emit(
                                nonce,
                                "user-services",
                                &user_services_digest(digest, &services_digest),
                            )
                        }),
                };
                if emitted.is_err() {
                    return ExitCode::FAILURE;
                }
                let extra = match mode {
                    Mode::Graphics(manifest) => graphics::run(nonce, digest, manifest, None, None),
                    Mode::UserXr(gfx_manifest, xr_manifest) => {
                        graphics::run(nonce, digest, gfx_manifest, Some(xr_manifest), None)
                    }
                    Mode::UserAudio {
                        client_sha,
                        negative,
                    } => audio::run(nonce, digest, client_sha, negative),
                    Mode::UserXrAudio {
                        graphics_manifest,
                        xr_manifest,
                        audio_client_sha,
                        audio_negative,
                    } => graphics::run(
                        nonce,
                        digest,
                        graphics_manifest,
                        Some(xr_manifest),
                        Some((audio_client_sha, audio_negative)),
                    ),
                    _ => Ok(()),
                };
                if let Err(reason) = extra {
                    (nonce, reason)
                } else {
                    return if emit(nonce, "pass", digest).is_ok() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    };
                }
            }
            Err(reason) => (nonce, reason),
        },
        Err(reason) => ("00000000000000000000000000000000", reason),
    };
    let _ = emit(outcome.0, "fail", outcome.1);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witness_context_rejects_truncated_and_extended_records() {
        let minimal = format!("{}\n{}\n", "a".repeat(32), "b".repeat(64));
        assert_eq!(
            context(minimal.as_bytes()),
            Ok((&"a".repeat(32)[..], &"b".repeat(64)[..], Mode::Minimal))
        );
        let with_services = format!("{minimal}{SERVICES_POLICY}\n");
        assert_eq!(
            context(with_services.as_bytes()),
            Ok((&"a".repeat(32)[..], &"b".repeat(64)[..], Mode::Services))
        );
        let with_user = format!("{with_services}{USER_SERVICES_POLICY}\n");
        assert_eq!(
            context(with_user.as_bytes()),
            Ok((&"a".repeat(32)[..], &"b".repeat(64)[..], Mode::UserServices))
        );
        assert!(with_user.len() <= 192);
        assert!(context(format!("{minimal}{USER_SERVICES_POLICY}\n").as_bytes()).is_err());
        assert!(context(format!("{with_user}{USER_SERVICES_POLICY}\n").as_bytes()).is_err());
        assert!(
            context(format!("{minimal}{USER_SERVICES_POLICY}\n{SERVICES_POLICY}\n").as_bytes())
                .is_err()
        );
        assert!(context(minimal.trim_end().as_bytes()).is_err());
        assert!(context(format!("{minimal}pass\n").as_bytes()).is_err());
        assert!(context(format!("{with_services}extra\n").as_bytes()).is_err());

        let graphics_pin = "c".repeat(64);
        let graphics_record = format!("{} {graphics_pin}\n", graphics::POLICY);
        let with_graphics = format!("{with_user}{graphics_record}");
        assert_eq!(
            context(with_graphics.as_bytes()),
            Ok((
                &"a".repeat(32)[..],
                &"b".repeat(64)[..],
                Mode::Graphics(&graphics_pin)
            ))
        );
        assert!(context(format!("{with_services}{graphics_record}").as_bytes()).is_err());
        assert!(context(format!("{with_graphics}{graphics_record}").as_bytes()).is_err());
        assert!(context(with_graphics.replace(&graphics_pin, "bad").as_bytes()).is_err());

        let xr_pin = "d".repeat(64);
        let xr_record = format!("{} {xr_pin}\n", xr::POLICY);
        let with_xr = format!("{with_graphics}{xr_record}");
        assert!(with_xr.len() <= 448);
        assert_eq!(
            context(with_xr.as_bytes()),
            Ok((
                &"a".repeat(32)[..],
                &"b".repeat(64)[..],
                Mode::UserXr(&graphics_pin, &xr_pin)
            ))
        );
        assert!(context(format!("{with_user}{xr_record}").as_bytes()).is_err());
        assert!(context(format!("{with_xr}{xr_record}").as_bytes()).is_err());
        assert!(context(with_xr.replace(&xr_pin, "bad").as_bytes()).is_err());

        let audio_pin = "e".repeat(64);
        let audio_record = format!("{} {audio_pin}\n", audio::POLICY);
        let neg_audio_record = format!("{} {audio_pin}\n", audio::NEGATIVE_POLICY);
        let with_audio = format!("{with_user}{audio_record}");
        let with_neg_audio = format!("{with_user}{neg_audio_record}");
        assert!(with_neg_audio.len() <= 448);
        assert_eq!(
            context(with_audio.as_bytes()),
            Ok((
                &"a".repeat(32)[..],
                &"b".repeat(64)[..],
                Mode::UserAudio {
                    client_sha: &audio_pin,
                    negative: false,
                }
            ))
        );
        assert_eq!(
            context(with_neg_audio.as_bytes()),
            Ok((
                &"a".repeat(32)[..],
                &"b".repeat(64)[..],
                Mode::UserAudio {
                    client_sha: &audio_pin,
                    negative: true,
                }
            ))
        );
        assert!(context(format!("{with_services}{audio_record}").as_bytes()).is_err());
        assert!(context(format!("{with_graphics}{audio_record}").as_bytes()).is_err());
        assert!(context(format!("{with_audio}{xr_record}").as_bytes()).is_err());
        assert!(context(with_audio.replace(&audio_pin, "bad").as_bytes()).is_err());

        // Combined XR+audio context requires exact trailing av::POLICY line.
        let av_line = format!("{}\n", av::POLICY);
        let combined_routed = format!("{with_xr}{audio_record}{av_line}");
        let combined_withheld = format!("{with_xr}{neg_audio_record}{av_line}");
        assert!(combined_routed.len() <= 640);
        assert!(combined_withheld.len() <= 640);
        assert_eq!(
            context(combined_routed.as_bytes()),
            Ok((
                &"a".repeat(32)[..],
                &"b".repeat(64)[..],
                Mode::UserXrAudio {
                    graphics_manifest: &graphics_pin,
                    xr_manifest: &xr_pin,
                    audio_client_sha: &audio_pin,
                    audio_negative: false,
                }
            ))
        );
        assert_eq!(
            context(combined_withheld.as_bytes()),
            Ok((
                &"a".repeat(32)[..],
                &"b".repeat(64)[..],
                Mode::UserXrAudio {
                    graphics_manifest: &graphics_pin,
                    xr_manifest: &xr_pin,
                    audio_client_sha: &audio_pin,
                    audio_negative: true,
                }
            ))
        );

        // Missing av::POLICY, standalone with av::POLICY, duplicates, and bad hex fail closed.
        assert!(context(format!("{with_xr}{audio_record}").as_bytes()).is_err());
        assert!(context(format!("{with_xr}{neg_audio_record}").as_bytes()).is_err());
        assert!(context(format!("{with_xr}{av_line}").as_bytes()).is_err());
        assert!(context(format!("{with_graphics}{av_line}").as_bytes()).is_err());
        assert!(context(format!("{with_audio}{av_line}").as_bytes()).is_err());
        assert!(context(format!("{with_user}{av_line}").as_bytes()).is_err());
        assert!(context(format!("{with_graphics}{audio_record}{av_line}").as_bytes()).is_err());
        assert!(context(format!("{combined_routed}{av_line}").as_bytes()).is_err());
        assert!(context(format!("{combined_routed}extra\n").as_bytes()).is_err());
        assert!(context(combined_routed.replace(&audio_pin, "bad").as_bytes()).is_err());
    }

    #[test]
    fn worker_arg_parsers_enforce_exact_allowed_flag_combinations() {
        let os = |items: &[&str]| {
            items
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
                .into_iter()
        };

        assert_eq!(
            parse_graphics_worker_args(os(&[])),
            Some(graphics::Coexist::None)
        );
        assert_eq!(
            parse_graphics_worker_args(os(&["--xr-coexist"])),
            Some(graphics::Coexist::Xr)
        );
        assert_eq!(
            parse_graphics_worker_args(os(&["--xr-audio-coexist"])),
            Some(graphics::Coexist::XrAudio)
        );
        assert_eq!(parse_graphics_worker_args(os(&["--unknown"])), None);
        assert_eq!(
            parse_graphics_worker_args(os(&["--xr-coexist", "--xr-audio-coexist"])),
            None
        );

        assert_eq!(parse_audio_worker_args(os(&[])), Some((false, false)));
        assert_eq!(
            parse_audio_worker_args(os(&["--no-wireplumber"])),
            Some((true, false))
        );
        assert_eq!(
            parse_audio_worker_args(os(&["--xr-coexist"])),
            Some((false, true))
        );
        assert_eq!(
            parse_audio_worker_args(os(&["--no-wireplumber", "--xr-coexist"])),
            Some((true, true))
        );
        assert_eq!(
            parse_audio_worker_args(os(&["--xr-coexist", "--no-wireplumber"])),
            None
        );
        assert_eq!(
            parse_audio_worker_args(os(&["--no-wireplumber", "--no-wireplumber"])),
            None
        );
        assert_eq!(parse_audio_worker_args(os(&["--unknown"])), None);
        assert_eq!(
            parse_audio_worker_args(os(&["--no-wireplumber", "--xr-coexist", "--extra"])),
            None
        );
    }
}

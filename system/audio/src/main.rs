// SPDX-License-Identifier: MIT
//! Pinned PipeWire/ALSA diagnostic for Frico's device-free ARM64 sandbox.

mod abi;
mod alsa;
mod context;
mod ipc_abi;
mod ipc_client;
mod ipc_supervisor;
mod pattern;
mod spa;

use std::ffi::{CStr, CString, OsString, c_char};
use std::fmt::Arguments;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;

use abi::{Library, symbol};
use ipc_client::{ConsumerOptions, ProducerOptions};
use ipc_supervisor::Scenario;
use pattern::{DEFAULT_TARGET_FRAMES, validate_target_frames};

const PIPEWIRE_VERSION: &CStr = c"1.6.8";
const SPA_ALSA: &CStr = c"/usr/lib/overpressure-spa-alsa/libspa-alsa.so";
const WIREPLUMBER_CONFIG: &CStr = c"wireplumber.conf";
const DEFAULT_QEMU_CPU: &str = "cortex-a76";
const MIN_TIMEOUT_MS: u64 = 100;
const MAX_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    SpaAlsa {
        expected_version: CString,
        provider: CString,
    },
    ContextResolve {
        expected_version: CString,
        provider: CString,
    },
    IpcProducer {
        expected_version: CString,
        options: ProducerOptions,
    },
    IpcConsumer {
        expected_version: CString,
        options: ConsumerOptions,
    },
    IpcSupervisor {
        expected_version: CString,
        scenario: Scenario,
        qemu_cpu: String,
        target_frames: usize,
    },
}

fn parse_timeout_ms_flag(args: &mut impl Iterator<Item = OsString>) -> Result<u64, &'static str> {
    let raw = args.next().ok_or("missing_timeout_ms")?;
    let text = raw.to_str().ok_or("invalid_timeout_ms")?;
    let value = text.parse::<u64>().map_err(|_| "invalid_timeout_ms")?;
    if (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&value) {
        Ok(value)
    } else {
        Err("timeout_ms_out_of_range")
    }
}

fn parse_target_frames_flag(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<usize, &'static str> {
    let raw = args.next().ok_or("missing_target_frames")?;
    let text = raw.to_str().ok_or("invalid_target_frames")?;
    let value = text.parse::<usize>().map_err(|_| "invalid_target_frames")?;
    validate_target_frames(value)
}

fn parse_nonempty_flag(
    args: &mut impl Iterator<Item = OsString>,
    err: &'static str,
) -> Result<String, &'static str> {
    let raw = args.next().ok_or(err)?;
    let value = raw.into_string().map_err(|_| err)?;
    if value.is_empty() {
        Err(err)
    } else {
        Ok(value)
    }
}

fn parse_marker_path_flag(
    args: &mut impl Iterator<Item = OsString>,
) -> Result<PathBuf, &'static str> {
    let raw = parse_nonempty_flag(args, "invalid_marker_path")?;
    let path = PathBuf::from(raw);
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.parent().is_none_or(|p| p.as_os_str().is_empty())
    {
        return Err("invalid_marker_path");
    }
    Ok(path)
}

impl Mode {
    fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self, &'static str> {
        let mut args = args.into_iter();
        let first = args.next();
        match first.as_ref().and_then(|v| v.to_str()) {
            Some("--context-resolve") => Ok(Self::ContextResolve {
                expected_version: argument(args.next(), PIPEWIRE_VERSION),
                provider: argument(args.next(), WIREPLUMBER_CONFIG),
            }),
            Some("--ipc-producer") => {
                let mut options = ProducerOptions {
                    timeout_ms: 15_000,
                    node_name: String::from("frico-ipc-producer"),
                    wait_signal: false,
                    autoconnect: false,
                    connected_file: None,
                    ready_file: None,
                    combined_hold: false,
                };
                while let Some(flag) = args.next() {
                    match flag.to_str() {
                        Some("--timeout-ms") => {
                            options.timeout_ms = parse_timeout_ms_flag(&mut args)?;
                        }
                        Some("--node-name") => {
                            options.node_name =
                                parse_nonempty_flag(&mut args, "invalid_node_name")?;
                        }
                        Some("--wait-signal") => options.wait_signal = true,
                        Some("--autoconnect") => options.autoconnect = true,
                        Some("--connected-file") => {
                            options.connected_file = Some(parse_marker_path_flag(&mut args)?);
                        }
                        Some("--ready-file") => {
                            options.ready_file = Some(parse_marker_path_flag(&mut args)?);
                        }
                        Some("--combined-hold") => options.combined_hold = true,
                        _ => return Err("unknown_ipc_flag"),
                    }
                }
                if options.combined_hold
                    && !(options.autoconnect
                        && options.connected_file.is_some()
                        && options.ready_file.is_some())
                {
                    return Err("combined_hold_requires_held_ipc");
                }
                Ok(Self::IpcProducer {
                    expected_version: PIPEWIRE_VERSION.to_owned(),
                    options,
                })
            }
            Some("--ipc-consumer") => {
                let mut options = ConsumerOptions {
                    target_frames: DEFAULT_TARGET_FRAMES,
                    timeout_ms: 15_000,
                    node_name: String::from("frico-ipc-consumer"),
                    autoconnect: false,
                    connected_file: None,
                    ready_file: None,
                    verified_file: None,
                    hold_signal: false,
                    combined_hold: false,
                };
                while let Some(flag) = args.next() {
                    match flag.to_str() {
                        Some("--target-frames") => {
                            options.target_frames = parse_target_frames_flag(&mut args)?;
                        }
                        Some("--timeout-ms") => {
                            options.timeout_ms = parse_timeout_ms_flag(&mut args)?;
                        }
                        Some("--node-name") => {
                            options.node_name =
                                parse_nonempty_flag(&mut args, "invalid_node_name")?;
                        }
                        Some("--autoconnect") => options.autoconnect = true,
                        Some("--connected-file") => {
                            options.connected_file = Some(parse_marker_path_flag(&mut args)?);
                        }
                        Some("--ready-file") => {
                            options.ready_file = Some(parse_marker_path_flag(&mut args)?);
                        }
                        Some("--verified-file") => {
                            options.verified_file = Some(parse_marker_path_flag(&mut args)?);
                        }
                        Some("--hold-signal") => options.hold_signal = true,
                        Some("--combined-hold") => options.combined_hold = true,
                        _ => return Err("unknown_ipc_flag"),
                    }
                }
                if options.hold_signal && !options.autoconnect {
                    return Err("hold_requires_autoconnect");
                }
                if options.combined_hold
                    && !(options.autoconnect
                        && options.connected_file.is_some()
                        && options.ready_file.is_some()
                        && options.verified_file.is_some())
                {
                    return Err("combined_hold_requires_held_ipc");
                }
                Ok(Self::IpcConsumer {
                    expected_version: PIPEWIRE_VERSION.to_owned(),
                    options,
                })
            }
            Some("--ipc-supervisor") => {
                let scenario = args
                    .next()
                    .and_then(|v| v.to_str().and_then(Scenario::parse))
                    .ok_or("unknown_ipc_scenario")?;
                let mut qemu_cpu = String::from(DEFAULT_QEMU_CPU);
                let mut target_frames = DEFAULT_TARGET_FRAMES;
                while let Some(flag) = args.next() {
                    match flag.to_str() {
                        Some("--cpu") => {
                            qemu_cpu = parse_nonempty_flag(&mut args, "invalid_cpu")?;
                        }
                        Some("--target-frames") => {
                            target_frames = parse_target_frames_flag(&mut args)?;
                        }
                        _ => return Err("unknown_ipc_flag"),
                    }
                }
                Ok(Self::IpcSupervisor {
                    expected_version: PIPEWIRE_VERSION.to_owned(),
                    scenario,
                    qemu_cpu,
                    target_frames,
                })
            }
            _ => Ok(Self::SpaAlsa {
                expected_version: argument(first, PIPEWIRE_VERSION),
                provider: argument(args.next(), SPA_ALSA),
            }),
        }
    }

    fn expected_version(&self) -> &CStr {
        match self {
            Self::SpaAlsa {
                expected_version, ..
            }
            | Self::ContextResolve {
                expected_version, ..
            }
            | Self::IpcProducer {
                expected_version, ..
            }
            | Self::IpcConsumer {
                expected_version, ..
            }
            | Self::IpcSupervisor {
                expected_version, ..
            } => expected_version.as_c_str(),
        }
    }
}

fn argument(value: Option<OsString>, default: &CStr) -> CString {
    // Unix argv cannot carry embedded NULs. Keep its byte representation for C.
    value.map_or_else(
        || default.to_owned(),
        |arg| CString::new(arg.as_bytes()).expect("argv contains no embedded NUL"),
    )
}

pub(crate) fn refusal(code: u8, message: Arguments<'_>) -> u8 {
    eprintln!("{message}");
    code
}

fn load_and_verify_pipewire(expected: &CStr) -> Result<Library, u8> {
    let pipewire = Library::open(c"libpipewire-0.3.so.0")
        .ok_or_else(|| refusal(10, format_args!("dlopen libpipewire-0.3.so.0 failed")))?;
    let version = symbol!(
        pipewire,
        c"pw_get_library_version",
        unsafe extern "C" fn() -> *const c_char
    )
    .ok_or_else(|| refusal(11, format_args!("dlsym pw_get_library_version failed")))?;
    // SAFETY: the pinned library exports this ABI and owns the returned string.
    let actual = unsafe { abi::string(version()) };
    println!(
        "pipewire_library_version={}",
        actual.unwrap_or(c"").to_string_lossy()
    );
    if actual != Some(expected) {
        return Err(refusal(20, format_args!("VERSION_MISMATCH")));
    }
    Ok(pipewire)
}

fn run(mode: &Mode) -> Result<(), u8> {
    let pipewire = load_and_verify_pipewire(mode.expected_version())?;
    match mode {
        Mode::ContextResolve { provider, .. } => context::resolve(&pipewire, provider),
        Mode::SpaAlsa { provider, .. } => {
            spa::probe_null_endpoints(provider)?;
            alsa::probe()
        }
        Mode::IpcProducer { options, .. } => ipc_client::run_producer(&pipewire, options),
        Mode::IpcConsumer { options, .. } => ipc_client::run_consumer(&pipewire, options),
        Mode::IpcSupervisor {
            scenario,
            qemu_cpu,
            target_frames,
            ..
        } => ipc_supervisor::run_supervisor(*scenario, qemu_cpu, *target_frames),
    }
}

fn main() -> ExitCode {
    let mode = match Mode::parse(std::env::args_os().skip(1)) {
        Ok(mode) => mode,
        Err(code) => {
            return ExitCode::from(refusal(2, format_args!("invalid_argument:{code}")));
        }
    };
    ExitCode::from(run(&mode).err().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_explicit_provider_arguments() {
        assert_eq!(
            Mode::parse([]),
            Ok(Mode::SpaAlsa {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                provider: SPA_ALSA.to_owned(),
            })
        );
        assert_eq!(
            Mode::parse(["1.4.9".into(), "/missing.so".into()]),
            Ok(Mode::SpaAlsa {
                expected_version: c"1.4.9".to_owned(),
                provider: c"/missing.so".to_owned(),
            })
        );
    }

    #[test]
    fn context_and_ipc_mode_argument_parsing() {
        assert_eq!(
            Mode::parse(["--context-resolve".into()]),
            Ok(Mode::ContextResolve {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                provider: WIREPLUMBER_CONFIG.to_owned(),
            })
        );
        assert_eq!(
            Mode::parse([
                "--ipc-supervisor".into(),
                "stereo-transfer".into(),
                "--target-frames".into(),
                "8192".into(),
            ]),
            Ok(Mode::IpcSupervisor {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                scenario: Scenario::StereoTransfer,
                qemu_cpu: String::from(DEFAULT_QEMU_CPU),
                target_frames: 8192,
            })
        );
        assert_eq!(
            Mode::parse([
                "--ipc-consumer".into(),
                "--timeout-ms".into(),
                "9000".into()
            ]),
            Ok(Mode::IpcConsumer {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                options: ConsumerOptions {
                    target_frames: DEFAULT_TARGET_FRAMES,
                    timeout_ms: 9000,
                    node_name: String::from("frico-ipc-consumer"),
                    autoconnect: false,
                    connected_file: None,
                    ready_file: None,
                    verified_file: None,
                    hold_signal: false,
                    combined_hold: false,
                },
            })
        );
        assert_eq!(
            Mode::parse(["--ipc-producer".into(), "--wait-signal".into()]),
            Ok(Mode::IpcProducer {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                options: ProducerOptions {
                    timeout_ms: 15_000,
                    node_name: String::from("frico-ipc-producer"),
                    wait_signal: true,
                    autoconnect: false,
                    connected_file: None,
                    ready_file: None,
                    combined_hold: false,
                },
            })
        );
        assert_eq!(
            Mode::parse([
                "--ipc-consumer".into(),
                "--autoconnect".into(),
                "--hold-signal".into(),
                "--node-name".into(),
                "frico-user-audio-consumer".into(),
                "--connected-file".into(),
                "/run/user/1000/frico-audio/connected".into(),
                "--ready-file".into(),
                "/run/user/1000/frico-audio/ready".into(),
                "--verified-file".into(),
                "/run/user/1000/frico-audio/verified".into(),
            ]),
            Ok(Mode::IpcConsumer {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                options: ConsumerOptions {
                    target_frames: DEFAULT_TARGET_FRAMES,
                    timeout_ms: 15_000,
                    node_name: String::from("frico-user-audio-consumer"),
                    autoconnect: true,
                    connected_file: Some(PathBuf::from("/run/user/1000/frico-audio/connected")),
                    ready_file: Some(PathBuf::from("/run/user/1000/frico-audio/ready")),
                    verified_file: Some(PathBuf::from("/run/user/1000/frico-audio/verified")),
                    hold_signal: true,
                    combined_hold: false,
                },
            })
        );
        assert_eq!(
            Mode::parse([
                "--ipc-producer".into(),
                "--autoconnect".into(),
                "--node-name".into(),
                "frico-user-audio-producer".into(),
                "--connected-file".into(),
                "/run/user/1000/frico-audio/prod-connected".into(),
                "--ready-file".into(),
                "/run/user/1000/frico-audio/prod-ready".into(),
            ]),
            Ok(Mode::IpcProducer {
                expected_version: PIPEWIRE_VERSION.to_owned(),
                options: ProducerOptions {
                    timeout_ms: 15_000,
                    node_name: String::from("frico-user-audio-producer"),
                    wait_signal: false,
                    autoconnect: true,
                    connected_file: Some(PathBuf::from(
                        "/run/user/1000/frico-audio/prod-connected",
                    )),
                    ready_file: Some(PathBuf::from("/run/user/1000/frico-audio/prod-ready")),
                    combined_hold: false,
                },
            })
        );
        assert_eq!(
            Mode::parse(["--ipc-consumer".into(), "--hold-signal".into()]),
            Err("hold_requires_autoconnect")
        );
        assert_eq!(
            Mode::parse([
                "--ipc-consumer".into(),
                "--ready-file".into(),
                "relative/path".into(),
            ]),
            Err("invalid_marker_path")
        );
        assert_eq!(
            Mode::parse([
                "--ipc-producer".into(),
                "--connected-file".into(),
                "/".into()
            ]),
            Err("invalid_marker_path")
        );
        assert_eq!(
            Mode::parse([
                "--ipc-supervisor".into(),
                "stereo-transfer".into(),
                "--target-frames".into(),
                "65536".into(),
            ])
            .map(|m| matches!(
                m,
                Mode::IpcSupervisor {
                    target_frames: 65_536,
                    ..
                }
            )),
            Ok(true)
        );
    }

    #[test]
    fn ipc_argument_parser_refuses_overflow_out_of_range_and_malformed_flags() {
        for bad_target in [
            "0",
            "-1",
            "4095",
            "65537",
            "262144",
            "18446744073709551616",
            "99999999999999999999999999999",
            "abc",
        ] {
            assert!(
                Mode::parse([
                    "--ipc-supervisor".into(),
                    "stereo-transfer".into(),
                    "--target-frames".into(),
                    bad_target.into(),
                ])
                .is_err(),
                "supervisor unexpectedly accepted --target-frames {bad_target}"
            );
            assert!(
                Mode::parse([
                    "--ipc-consumer".into(),
                    "--target-frames".into(),
                    bad_target.into(),
                ])
                .is_err(),
                "consumer unexpectedly accepted --target-frames {bad_target}"
            );
        }
        assert_eq!(
            Mode::parse(["--ipc-consumer".into(), "--target-frames".into()]),
            Err("missing_target_frames")
        );
        assert_eq!(
            Mode::parse(["--ipc-supervisor".into(), "unknown".into()]),
            Err("unknown_ipc_scenario")
        );
        assert_eq!(
            Mode::parse(["--ipc-producer".into(), "--timeout-ms".into(), "0".into()]),
            Err("timeout_ms_out_of_range")
        );
        assert_eq!(
            Mode::parse([
                "--ipc-producer".into(),
                "--timeout-ms".into(),
                "18446744073709551616".into(),
            ]),
            Err("invalid_timeout_ms")
        );
        assert_eq!(
            Mode::parse(["--ipc-consumer".into(), "--bogus".into()]),
            Err("unknown_ipc_flag")
        );
    }

    #[test]
    fn combined_hold_requires_validated_held_ipc_and_preserves_general_timeout_cap() {
        // Routed and withheld-WirePlumber held IPC consumer + producer modes accept --combined-hold.
        for hold_sig in [true, false] {
            let mut args = vec![
                OsString::from("--ipc-consumer"),
                OsString::from("--autoconnect"),
                OsString::from("--timeout-ms"),
                OsString::from("50000"),
                OsString::from("--connected-file"),
                OsString::from("/run/user/1000/frico-audio/c-connected"),
                OsString::from("--ready-file"),
                OsString::from("/run/user/1000/frico-audio/c-ready"),
                OsString::from("--verified-file"),
                OsString::from("/run/user/1000/frico-audio/c-verified"),
                OsString::from("--combined-hold"),
            ];
            if hold_sig {
                args.push(OsString::from("--hold-signal"));
            }
            let parsed = Mode::parse(args).unwrap();
            assert!(matches!(
                parsed,
                Mode::IpcConsumer {
                    options: ConsumerOptions {
                        timeout_ms: 50_000,
                        hold_signal,
                        combined_hold: true,
                        ..
                    },
                    ..
                } if hold_signal == hold_sig
            ));
        }

        for wait_sig in [true, false] {
            let mut args = vec![
                OsString::from("--ipc-producer"),
                OsString::from("--autoconnect"),
                OsString::from("--timeout-ms"),
                OsString::from("50000"),
                OsString::from("--connected-file"),
                OsString::from("/run/user/1000/frico-audio/p-connected"),
                OsString::from("--ready-file"),
                OsString::from("/run/user/1000/frico-audio/p-ready"),
                OsString::from("--combined-hold"),
            ];
            if wait_sig {
                args.push(OsString::from("--wait-signal"));
            }
            let parsed = Mode::parse(args).unwrap();
            assert!(matches!(
                parsed,
                Mode::IpcProducer {
                    options: ProducerOptions {
                        timeout_ms: 50_000,
                        wait_signal,
                        combined_hold: true,
                        ..
                    },
                    ..
                } if wait_signal == wait_sig
            ));
        }

        // General 60s --timeout-ms ceiling stays strictly enforced even with --combined-hold.
        assert_eq!(
            Mode::parse([
                "--ipc-consumer".into(),
                "--autoconnect".into(),
                "--timeout-ms".into(),
                "60001".into(),
                "--connected-file".into(),
                "/run/user/1000/frico-audio/c-connected".into(),
                "--ready-file".into(),
                "/run/user/1000/frico-audio/c-ready".into(),
                "--verified-file".into(),
                "/run/user/1000/frico-audio/c-verified".into(),
                "--combined-hold".into(),
            ]),
            Err("timeout_ms_out_of_range")
        );
        assert_eq!(
            Mode::parse([
                "--ipc-producer".into(),
                "--autoconnect".into(),
                "--timeout-ms".into(),
                "60001".into(),
                "--connected-file".into(),
                "/run/user/1000/frico-audio/p-connected".into(),
                "--ready-file".into(),
                "/run/user/1000/frico-audio/p-ready".into(),
                "--combined-hold".into(),
            ]),
            Err("timeout_ms_out_of_range")
        );

        // Missing autoconnect or marker files fails closed.
        for bad in [
            vec!["--ipc-consumer", "--combined-hold"],
            vec![
                "--ipc-consumer",
                "--autoconnect",
                "--connected-file",
                "/run/user/1000/frico-audio/c-connected",
                "--ready-file",
                "/run/user/1000/frico-audio/c-ready",
                "--combined-hold",
            ],
            vec![
                "--ipc-consumer",
                "--connected-file",
                "/run/user/1000/frico-audio/c-connected",
                "--ready-file",
                "/run/user/1000/frico-audio/c-ready",
                "--verified-file",
                "/run/user/1000/frico-audio/c-verified",
                "--combined-hold",
            ],
            vec!["--ipc-producer", "--combined-hold"],
            vec![
                "--ipc-producer",
                "--autoconnect",
                "--connected-file",
                "/run/user/1000/frico-audio/p-connected",
                "--combined-hold",
            ],
            vec![
                "--ipc-producer",
                "--connected-file",
                "/run/user/1000/frico-audio/p-connected",
                "--ready-file",
                "/run/user/1000/frico-audio/p-ready",
                "--combined-hold",
            ],
        ] {
            assert_eq!(
                Mode::parse(bad.into_iter().map(OsString::from)),
                Err("combined_hold_requires_held_ipc")
            );
        }

        // Rejected in supervisor mode.
        assert_eq!(
            Mode::parse([
                "--ipc-supervisor".into(),
                "stereo-transfer".into(),
                "--combined-hold".into(),
            ]),
            Err("unknown_ipc_flag")
        );
    }
}

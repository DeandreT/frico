// SPDX-License-Identifier: MIT

use graphics_check::{abi::*, display, policy, report, vulkan};
use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

const USAGE: &str = "\
Usage: frico-gfx-check [options]
       frico-gfx-check --dxvk-status [--mode hardware|gpu-only|lavapipe-test]
       frico-gfx-check --vkd3d-status [--mode hardware|gpu-only|lavapipe-test]
                                    JSON only; inspect selected Vulkan adapter without rendering

Options:
  --mode <hardware|gpu-only|lavapipe-test>
                                    Gate mode (default: hardware)
                                    hardware: requires Mesa Turnip Adreno 650 offscreen
                                              4320x2160 stereo render + direct-display exts
                                              AND a live refresh-verified 4320x2160 mode
                                              (--drm-card or --probe-vk-display). Offline
                                              mode files/sysfs never satisfy hardware_ready.
                                    gpu-only: verifies Mesa Turnip Adreno 650 offscreen
                                              stereo render + direct-display exts without
                                              requiring a live display probe (hardware_ready=false).
                                    lavapipe-test: requires Mesa lavapipe (CPU), refuses
                                              hardware GPUs, always sets hardware_ready=false.
  --target-hz <90|72>               Preferred PICO 4 panel mode refresh (default: 90)
  --width <W> --height <H>          Stereo surface dimensions (default: 4320x2160)
  --drm-sysfs-dir <DIR>             Read-only DRM sysfs connector dir (no /dev/dri open;
                                    resolution-only on kernel sysfs, never implies hardware_ready)
  --drm-card <PATH>                 Opt-in O_RDONLY DRM UAPI mode query (probe-free GETCONNECTOR,
                                    no SETMASTER/SETCRTC/ATOMIC; note Linux may assign implicit
                                    DRM master to the first opener of a primary node until closed)
  --modes-file <PATH>               Offline mode-timing descriptor fixture (never implies hardware_ready)
  --probe-vk-display                Opt-in read-only VK_KHR_display query (forbidden in lavapipe-test)
  --skip-render                     Validate display mode input without running Vulkan
  --inject-corrupt-eye <none|swap|bleed|zero>
                                    Negative-test fault injection into stereo routing
  --format <json|text>              Output format (default: json)
  --help                            Show this help
";

#[derive(Default)]
struct Input {
    sysfs: Option<PathBuf>,
    card: Option<PathBuf>,
    modes: Option<PathBuf>,
}

fn integer(value: &OsString) -> Option<u32> {
    let string = value
        .to_str()?
        .trim_start_matches(|c: char| c.is_ascii_whitespace());
    let n = if let Some(digits) = string.strip_prefix('-') {
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()?.wrapping_neg()
    } else {
        string.parse::<u64>().ok()?
    };
    (n <= 1_000_000).then_some(n as u32)
}

fn mode(value: &OsString) -> Option<FricoRunMode> {
    match value.to_str()? {
        "hardware" => Some(FRICO_RUN_MODE_HARDWARE),
        "gpu-only" => Some(FRICO_RUN_MODE_GPU_ONLY),
        "lavapipe-test" => Some(FRICO_RUN_MODE_LAVAPIPE_TEST),
        _ => None,
    }
}

fn parse(
    mut args: impl Iterator<Item = OsString>,
) -> Result<Option<(FricoGfxConfig, Input)>, (String, bool)> {
    let mut cfg = FricoGfxConfig {
        mode: FRICO_RUN_MODE_HARDWARE,
        target_hz: 90,
        width: FRICO_PICO4_SURFACE_WIDTH,
        height: FRICO_PICO4_SURFACE_HEIGHT,
        ..Default::default()
    };
    let mut input = Input::default();
    while let Some(arg) = args.next() {
        let flag = arg.to_string_lossy();
        let invalid = |message: &str| (message.to_owned(), false);
        let unknown = || (format!("unknown or incomplete option '{flag}'"), true);
        match &*flag {
            "--help" | "-h" => return Ok(None),
            "--probe-vk-display" => cfg.probe_vk_display = true,
            "--skip-render" => cfg.skip_render = true,
            "--mode" => {
                let value = args.next().ok_or_else(unknown)?;
                cfg.mode = mode(&value).ok_or_else(|| {
                    invalid(&format!(
                        "invalid --mode '{}' (expected hardware, gpu-only, or lavapipe-test)",
                        value.to_string_lossy()
                    ))
                })?;
            }
            "--target-hz" => {
                cfg.target_hz = integer(&args.next().ok_or_else(unknown)?)
                    .filter(|hz| matches!(hz, 90 | 72))
                    .ok_or_else(|| invalid("--target-hz must be 90 or 72"))?
            }
            "--width" => {
                cfg.width = integer(&args.next().ok_or_else(unknown)?)
                    .ok_or_else(|| invalid("invalid --width"))?
            }
            "--height" => {
                cfg.height = integer(&args.next().ok_or_else(unknown)?)
                    .ok_or_else(|| invalid("invalid --height"))?
            }
            "--drm-sysfs-dir" => input.sysfs = Some(args.next().ok_or_else(unknown)?.into()),
            "--drm-card" => input.card = Some(args.next().ok_or_else(unknown)?.into()),
            "--modes-file" => input.modes = Some(args.next().ok_or_else(unknown)?.into()),
            "--inject-corrupt-eye" => {
                let value = args.next().ok_or_else(unknown)?;
                cfg.inject_fault = match value.to_str() {
                    Some("none") => FRICO_FAULT_NONE,
                    Some("swap") => FRICO_FAULT_SWAP_EYES,
                    Some("bleed") => FRICO_FAULT_BLEED_SEAM,
                    Some("zero") => FRICO_FAULT_ZERO_RIGHT,
                    _ => {
                        return Err(invalid(&format!(
                            "invalid --inject-corrupt-eye '{}'",
                            value.to_string_lossy()
                        )));
                    }
                };
            }
            "--format" => {
                let value = args.next().ok_or_else(unknown)?;
                cfg.format_text = match value.to_str() {
                    Some("json") => false,
                    Some("text") => true,
                    _ => {
                        return Err(invalid(&format!(
                            "invalid --format '{}' (expected json or text)",
                            value.to_string_lossy()
                        )));
                    }
                };
            }
            _ => return Err(unknown()),
        }
    }
    if cfg.mode == FRICO_RUN_MODE_LAVAPIPE_TEST && (cfg.probe_vk_display || input.card.is_some()) {
        return Err((
            "--probe-vk-display and --drm-card are forbidden in --mode lavapipe-test".into(),
            false,
        ));
    }
    if [
        input.sysfs.is_some(),
        input.card.is_some(),
        input.modes.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count()
        > 1
    {
        return Err((
            "specify at most one of --drm-sysfs-dir, --drm-card, or --modes-file".into(),
            false,
        ));
    }
    Ok(Some((cfg, input)))
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let query: Option<fn(FricoRunMode) -> serde_json::Value> =
        match args.next().as_deref().and_then(|s| s.to_str()) {
            Some("--dxvk-status") => Some(vulkan::dxvk_status),
            Some("--vkd3d-status") => Some(vulkan::vkd3d_status),
            _ => None,
        };
    if let Some(query) = query {
        let mode = match (args.next(), args.next(), args.next()) {
            (None, None, None) => Some(FRICO_RUN_MODE_HARDWARE),
            (Some(flag), Some(value), None) if flag == "--mode" => mode(&value),
            _ => None,
        };
        let Some(mode) = mode else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        println!("{}", query(mode));
        return ExitCode::SUCCESS;
    }
    if std::env::args_os().skip(1).eq(["--turnip-status"]) {
        println!("{}", vulkan::turnip_status());
        return ExitCode::SUCCESS;
    }
    let (cfg, input) = match parse(std::env::args_os().skip(1)) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            let _ = io::stdout().lock().write_all(USAGE.as_bytes());
            return ExitCode::SUCCESS;
        }
        Err((message, help)) => {
            eprintln!("error: {message}");
            if help {
                eprint!("{USAGE}");
            }
            return ExitCode::from(2);
        }
    };
    let mut result = FricoGfxReport {
        selected_device_index: -1,
        ..Default::default()
    };
    let modes = &mut result.display_input;
    let display = if let Some(path) = input.sysfs {
        display::sysfs(&path, modes)
    } else if let Some(path) = input.modes {
        display::modes(&path, modes)
    } else if let Some(path) = input.card {
        display::card(&path, modes)
    } else {
        Ok(())
    };
    if let Err(error) = display {
        result.display.evaluated = true;
        result.display.target_hz = cfg.target_hz;
        result.display.selected_index = -1;
        for ((a, b), c) in result
            .error
            .iter_mut()
            .zip(&mut result.display.diagnostic)
            .take(255)
            .zip(error.bytes())
        {
            *a = c as _;
            *b = c as _;
        }
    }
    if !cfg.skip_render {
        vulkan::run(&cfg, &mut result);
    }
    policy::evaluate(&cfg, &mut result);
    let stdout = io::stdout().lock();
    let _ = if cfg.format_text {
        report::write_text(stdout, &result)
    } else {
        report::write_json(stdout, &result)
    };
    let passed = if cfg.skip_render {
        matches!(
            result.verdict,
            FRICO_VERDICT_DISPLAY_FIXTURE_OK | FRICO_VERDICT_LIVE_DISPLAY_MODE_ADVERTISED_ONLY
        )
    } else {
        match cfg.mode {
            FRICO_RUN_MODE_LAVAPIPE_TEST => {
                result.verdict == FRICO_VERDICT_SOFTWARE_LAVAPIPE_ONLY
                    && result.software_test_passed
                    && !result.hardware_ready
                    && !result.gpu_offscreen_ready
            }
            FRICO_RUN_MODE_GPU_ONLY => {
                result.verdict == FRICO_VERDICT_GPU_OFFSCREEN_READY_ONLY
                    && result.gpu_offscreen_ready
                    && !result.hardware_ready
            }
            _ => {
                result.verdict == FRICO_VERDICT_HARDWARE_READY
                    && result.hardware_ready
                    && result.gpu_offscreen_ready
                    && result.live_display_mode_advertised
            }
        }
    };
    ExitCode::from(u8::from(!passed))
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use frico_diag_init::early::{
    ROOT_COMPATIBLE, Sampler, Terminal, boot_environment, boottime, mount_sys, open_sys, read_sys,
    refuse_environment, supervise,
};
use frico_diag_init::policy::{
    ATTR_MAX, BATTERY_COMPATIBLE, Charge, DT_MAX, Declaration, SAMPLE_PERIOD, Stop, Temperatures,
    attribute, compatible_tokens, dt_node_enabled, gadget_window, is_phoenix,
};

use crate::gadget;

static TERMINAL: Terminal = Terminal::new();
static OBSERVER_STOP: OnceLock<Stop> = OnceLock::new();
static LAST_PASS_MS: AtomicU64 = AtomicU64::new(0);
const THERMAL_LIMIT: usize = 256;
const DT_NODE_LIMIT: usize = 8192;
const DT_ENTRY_LIMIT: usize = 65_536;
const DT_BASE: &str = "firmware/devicetree/base";

pub fn run(marker: &'static str) -> ! {
    if !boot_environment() {
        refuse_environment();
    }
    supervise(sample, marker, &TERMINAL, &OBSERVER_STOP);
}

fn sample(sampler: &Sampler) -> Result<(), Stop> {
    let result = sample_loop(sampler);
    LAST_PASS_MS.store(0, Ordering::Release);
    TERMINAL.wake_reporter();
    result
}

fn sample_loop(sampler: &Sampler) -> Result<(), Stop> {
    let sys = mount_sys()?;
    let board = read_sys(&sys, ROOT_COMPATIBLE, DT_MAX).map_err(|_| Stop::IncompatibleBoard)?;
    if !is_phoenix(&board) {
        return Err(Stop::IncompatibleBoard);
    }
    no_block_devices()?;
    battery_driver(&sys)?;
    let mut first = true;
    loop {
        let started = boottime().map_err(|_| Stop::Clock)?;
        no_block_devices()?;
        temperatures(&sys)?;
        let charge = battery(&sys)?;
        sampler.heartbeat(started)?;
        LAST_PASS_MS.store(started.as_millis() as u64, Ordering::Release);
        if first {
            first = false;
            let diagnostics_root = sys.try_clone().map_err(|_| Stop::Gadget)?;
            std::thread::Builder::new()
                .spawn(move || {
                    if let Err(stop) =
                        gadget::report(&diagnostics_root, charge, &TERMINAL, &OBSERVER_STOP)
                    {
                        let _ = OBSERVER_STOP.set(stop);
                    }
                })
                .map_err(|_| Stop::Gadget)?;
        }
        let elapsed = boottime().map_err(|_| Stop::Clock)?.saturating_sub(started);
        std::thread::sleep(SAMPLE_PERIOD.saturating_sub(elapsed));
    }
}

fn no_block_devices() -> Result<(), Stop> {
    match fs::read_dir("/sys/class/block") {
        Ok(mut entries) => entries.next().map_or(Ok(()), |_| Err(Stop::BlockDevice)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(Stop::BlockDevice),
    }
}

fn temperatures(sys: &File) -> Result<(), Stop> {
    let mut temperatures = Temperatures::default();
    let entries = fs::read_dir("/sys/class/thermal").map_err(|_| Stop::MissingThermal)?;
    for (index, entry) in entries.enumerate() {
        if index >= THERMAL_LIMIT {
            return Err(Stop::ThermalScan);
        }
        let entry = entry.map_err(|_| Stop::ThermalScan)?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| numbered(name, "thermal_zone"))
        {
            continue;
        }
        let path = Path::new("class/thermal").join(entry.file_name());
        let name = read_sys(sys, path.join("type"), ATTR_MAX).map_err(|_| Stop::ThermalScan)?;
        let name = attribute(&name).ok_or(Stop::ThermalScan)?;
        temperatures.add(name, || read_sys(sys, path.join("temp"), ATTR_MAX).ok())?;
    }
    temperatures.finish()
}

fn battery_driver(sys: &File) -> Result<(), Stop> {
    for path in [
        "class/power_supply/battery/device/of_node/compatible",
        "class/power_supply/battery/of_node/compatible",
    ] {
        match read_sys(sys, path, DT_MAX) {
            Ok(raw) => {
                if compatible_tokens(&raw)
                    .is_some_and(|mut tokens| tokens.any(|token| token == BATTERY_COMPATIBLE))
                {
                    return Ok(());
                }
                return Err(Stop::InvalidBattery);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Stop::InvalidBattery),
        }
    }
    Err(Stop::MissingBattery)
}

fn battery(sys: &File) -> Result<Charge, Stop> {
    let base = Path::new("class/power_supply/battery");
    let read = |name| {
        read_sys(sys, base.join(name), ATTR_MAX).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Stop::MissingBattery,
            _ => Stop::InvalidBattery,
        })
    };
    Charge::check(
        Some(&read("capacity")?),
        Some(&read("status")?),
        Some(&read("temp")?),
    )
}

fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|digits| {
        !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

#[derive(Default)]
struct Declarations {
    panel: Declaration,
    adreno650: Declaration,
    camera: Declaration,
    slpi: Declaration,
    adsp: Declaration,
    cdsp: Declaration,
}

impl Declarations {
    fn add(&mut self, token: &str, enabled: bool) {
        let declaration = match token {
            "pico,phoenix-ls026b3sa" => &mut self.panel,
            "qcom,adreno-650.2" => &mut self.adreno650,
            "pico,phoenix-ov7251" | "pico,phoenix-imx471" => &mut self.camera,
            "qcom,sm8250-slpi-pas" => &mut self.slpi,
            "qcom,sm8250-adsp-pas" => &mut self.adsp,
            "qcom,sm8250-cdsp-pas" => &mut self.cdsp,
            _ => return,
        };
        declaration.observe(enabled);
    }
}

fn declarations(sys: &File) -> Option<Declarations> {
    let mut result = Declarations::default();
    let mut entries = 0;
    let mut nodes = 1;
    let mut dirs = vec![(PathBuf::from(DT_BASE), 0, true)];
    while let Some((dir, depth, parent_enabled)) = dirs.pop() {
        let status = if parent_enabled {
            match read_sys(sys, dir.join("status"), ATTR_MAX) {
                Ok(raw) => Some(raw),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(_) => return None,
            }
        } else {
            None
        };
        let enabled = dt_node_enabled(parent_enabled, status.as_deref())?;
        match read_sys(sys, dir.join("compatible"), DT_MAX) {
            Ok(raw) => compatible_tokens(&raw)?.for_each(|token| result.add(token, enabled)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        for entry in fs::read_dir(Path::new("/sys").join(&dir)).ok()? {
            entries += 1;
            if entries > DT_ENTRY_LIMIT {
                return None;
            }
            let entry = entry.ok()?;
            if entry.file_type().ok()?.is_dir() {
                nodes += 1;
                if depth == 32 || nodes > DT_NODE_LIMIT {
                    return None;
                }
                dirs.push((dir.join(entry.file_name()), depth + 1, enabled));
            }
        }
    }
    Some(result)
}

fn observed(path: &str, limit: usize, check: impl Fn(&str) -> bool) -> &'static str {
    let Ok(entries) = fs::read_dir(path) else {
        return "unavailable";
    };
    for (index, entry) in entries.enumerate() {
        if index >= limit {
            return "unavailable";
        }
        let Ok(entry) = entry else {
            return "unavailable";
        };
        if entry.file_name().to_str().is_some_and(&check) {
            return "observed";
        }
    }
    "not_observed"
}

fn bound_adreno(sys: &File) -> &'static str {
    observed("/sys/bus/platform/devices", 1024, |name| {
        let path = Path::new("bus/platform/devices").join(name);
        let Ok(raw) = read_sys(sys, path.join("of_node/compatible"), DT_MAX) else {
            return false;
        };
        compatible_tokens(&raw)
            .is_some_and(|mut tokens| tokens.any(|token| token == "qcom,adreno-650.2"))
            && open_sys(sys, &path.join("driver"), true).is_ok()
    })
}

fn remoteproc(sys: &File, target: &str) -> &'static str {
    observed("/sys/class/remoteproc", 32, |name| {
        if !numbered(name, "remoteproc") {
            return false;
        }
        read_sys(
            sys,
            Path::new("class/remoteproc").join(name).join("name"),
            ATTR_MAX,
        )
        .ok()
        .is_some_and(|raw| attribute(&raw) == Some(target))
    })
}

fn declared(
    dt: &Option<Declarations>,
    field: impl FnOnce(&Declarations) -> &Declaration,
) -> &'static str {
    dt.as_ref().map_or("unknown", |dt| field(dt).label())
}

pub fn summary(sys: &File, charge: Charge) -> String {
    let dt = declarations(sys);
    let charge = match charge {
        Charge::Charging => "charging",
        Charge::Discharging => "discharging",
        Charge::NotCharging => "not_charging",
        Charge::Full => "full",
    };
    let panel = observed("/sys/class/drm", 64, |name| {
        name.split_once("-DSI-")
            .is_some_and(|(card, dsi)| numbered(card, "card") && numbered(dsi, ""))
    });
    let fan = if open_sys(sys, Path::new("class/tty/ttyHS1"), true).is_ok() {
        "observed"
    } else {
        "not_observed"
    };
    let camera = observed("/sys/class/video4linux", 64, |name| numbered(name, "video"));
    let iio = observed("/sys/bus/iio/devices", 64, |name| {
        numbered(name, "iio:device")
    });
    format!(
        concat!(
            "FRICO_DIAG TELEMETRY board=phoenix tsens=14 pmic=3 battery=pm8150b charge={} ",
            "fan_uart={} fan_operation=unverified panel_dt={} dsi_class={} adreno_dt={} adreno_bound={} ",
            "camera_dt={} video_class={} iio_class={} slpi_dt={} slpi_class={} ",
            "adsp_dt={} adsp_class={} cdsp_dt={} cdsp_class={} runtime_operation=unverified\n"
        ),
        charge,
        fan,
        declared(&dt, |dt| &dt.panel),
        panel,
        declared(&dt, |dt| &dt.adreno650),
        bound_adreno(sys),
        declared(&dt, |dt| &dt.camera),
        camera,
        iio,
        declared(&dt, |dt| &dt.slpi),
        remoteproc(sys, "slpi"),
        declared(&dt, |dt| &dt.adsp),
        remoteproc(sys, "adsp"),
        declared(&dt, |dt| &dt.cdsp),
        remoteproc(sys, "cdsp"),
    )
}

pub fn allowed_gadget_window() -> bool {
    let last = LAST_PASS_MS.load(Ordering::Acquire);
    boottime().is_ok_and(|now| {
        gadget_window(
            now,
            (last != 0).then_some(Duration::from_millis(last)),
            TERMINAL.stopping(),
        )
    })
}

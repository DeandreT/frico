// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

mod events;
#[path = "../loader.rs"]
mod loader;

use std::{
    env,
    ffi::{CStr, c_int, c_void},
    fs::File,
    io::{self, Read},
    mem::MaybeUninit,
    os::fd::FromRawFd,
    path::Path,
    process::ExitCode,
    sync::{Mutex, OnceLock},
    thread,
    time::{Duration, Instant},
};

use events::{DEVICES, Events, Pose};
use loader::Library;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const DRIVER: &CStr = c"/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so";
const INTERFACE_NOT_FOUND: i32 = 105;
const SAMPLE_WINDOW: Duration = Duration::from_secs(2);
const SAMPLE_INTERVAL: Duration = Duration::from_millis(25);

const STOCK_41_BYTES: u64 = 1_958_544;
const STOCK_41_SHA256: &str = "7087f20389855e2d1f7cefde119acef7c74ea3f0389f3a9c61a9076248029906";
const REPAIRED_BYTES: u64 = 1_678_472;
const REPAIRED_SHA256: &str = "dd9b4f8c990561749892d0797c8fa91b35a9053f12c2c9f0bc383b53a167be64";

unsafe extern "C" {
    fn frico_lifecycle_abi_ok() -> bool;
    fn frico_lifecycle_factory(symbol: *mut c_void, error: *mut c_int) -> *mut c_void;
    fn frico_lifecycle_with_context(
        events: *const c_void,
        missing: bool,
        run: extern "C" fn(*const c_void, *mut c_void),
        runner: *const c_void,
    );
    fn frico_lifecycle_init(provider: *mut c_void, context: *mut c_void) -> c_int;
    fn frico_lifecycle_activate(device: *mut c_void, index: u32) -> c_int;
    fn frico_lifecycle_frame(provider: *mut c_void);
    fn frico_lifecycle_deactivate(device: *mut c_void);
    fn frico_lifecycle_cleanup(provider: *mut c_void);
    fn frico_lifecycle_get_pose(device: *mut c_void, out: *mut Pose);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    Simulated,
    HmdOnly,
    LeftOnly,
    RightOnly,
    NoHardware,
    Registration,
    MissingSettings,
}

impl Case {
    fn name(self) -> &'static str {
        match self {
            Self::Simulated => "simulated",
            Self::HmdOnly => "hmd-only",
            Self::LeftOnly => "left-only",
            Self::RightOnly => "right-only",
            Self::NoHardware => "no-hardware",
            Self::Registration => "registration",
            Self::MissingSettings => "missing-settings",
        }
    }

    fn devices(self) -> [bool; 3] {
        match self {
            Self::NoHardware | Self::MissingSettings => [false; 3],
            Self::HmdOnly => [true, false, false],
            Self::LeftOnly => [true, true, false],
            Self::RightOnly => [true, false, true],
            Self::Simulated | Self::Registration => [true; 3],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DriverVariant {
    Stock,
    Repaired,
    PicoOnly,
    FramePico,
    ControllerFixture,
}

impl DriverVariant {
    fn name(self) -> &'static str {
        match self {
            Self::Stock => "stock",
            Self::Repaired => "repaired",
            Self::PicoOnly => "pico-only",
            Self::FramePico => "frame-pico",
            Self::ControllerFixture => "controller-fixture",
        }
    }

    fn pin(self) -> (u64, &'static str) {
        match self {
            Self::Stock => (STOCK_41_BYTES, STOCK_41_SHA256),
            Self::Repaired => (REPAIRED_BYTES, REPAIRED_SHA256),
            Self::PicoOnly => (
                1_671_032,
                "41dac80eacef7ad94ab0af02e8f03cca438de3fa304f42ef124ccde0d51bed98",
            ),
            Self::FramePico => (
                1_670_744,
                "77a401432c8a0f2d176b2259b3d65113593f24ff140abc0dc825d53cf3716f1a",
            ),
            Self::ControllerFixture => (
                1_678_584,
                "680da4004d83ffb94a0ae449e45bc7ccc436f67181bd5e05804d2eb3cdbe2b0b",
            ),
        }
    }
}

struct VerifiedDriver {
    variant: DriverVariant,
    bytes: u64,
    sha256: String,
}

fn validate_case_variant(case: Case, variant: DriverVariant) -> Result<(), String> {
    if case == Case::Simulated && variant == DriverVariant::Stock {
        return Err(
            "stock pico4-monado-25.1.0-41 is refused for simulated activation (null get_battery_status)"
                .into(),
        );
    }
    match (case, variant) {
        (Case::MissingSettings, _)
        | (Case::NoHardware, DriverVariant::PicoOnly | DriverVariant::FramePico)
        | (Case::Registration, DriverVariant::Stock | DriverVariant::Repaired)
        | (Case::Simulated, DriverVariant::Repaired | DriverVariant::ControllerFixture)
        | (Case::HmdOnly | Case::LeftOnly | Case::RightOnly, DriverVariant::ControllerFixture) => {
            Ok(())
        }
        _ => Err("case incompatible with pinned driver".into()),
    }
}

fn verify_driver_digest(
    case: Case,
    variant: DriverVariant,
    bytes: u64,
    sha256: &str,
) -> Result<VerifiedDriver, String> {
    validate_case_variant(case, variant)?;
    let (expected_bytes, expected_sha256) = variant.pin();
    if bytes != expected_bytes {
        return Err(format!(
            "staged driver size mismatch for {}: expected {expected_bytes}, got {bytes}",
            variant.name()
        ));
    }
    if sha256 != expected_sha256 {
        return Err(format!(
            "staged driver SHA-256 mismatch for {}: expected {expected_sha256}, got {sha256}",
            variant.name()
        ));
    }
    Ok(VerifiedDriver {
        variant,
        bytes,
        sha256: sha256.to_owned(),
    })
}

fn verify_staged_driver(
    path: &CStr,
    case: Case,
    variant: DriverVariant,
) -> Result<VerifiedDriver, String> {
    validate_case_variant(case, variant)?;
    let (expected_bytes, _) = variant.pin();
    // SAFETY: path is a valid NUL-terminated C string; O_NOFOLLOW | O_NONBLOCK prevents symlink/FIFO blocks.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed to open staged driver: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: fd is a freshly opened valid file descriptor owned solely by `file`.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut stat_buf = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: valid owned descriptor and properly aligned stat buffer.
    if unsafe { libc::fstat(fd, stat_buf.as_mut_ptr()) } != 0 {
        return Err(format!(
            "failed to fstat staged driver: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: fstat succeeded and initialized stat_buf.
    let stat_buf = unsafe { stat_buf.assume_init() };
    if (stat_buf.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err("staged driver is not a regular file".into());
    }
    let stat_size = u64::try_from(stat_buf.st_size).map_err(|_| "negative driver size")?;
    if stat_size != expected_bytes {
        return Err(format!(
            "staged driver size mismatch for {}: expected {expected_bytes}, got {stat_size}",
            variant.name()
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16_384];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("failed reading staged driver: {err}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_bytes {
            return Err("staged driver grew beyond pinned size".into());
        }
        hasher.update(&buf[..n]);
    }
    let digest = format_hex(&hasher.finalize());
    verify_driver_digest(case, variant, total, &digest)
}

fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

struct Runner {
    case: Case,
    provider: *mut c_void,
    events: Mutex<Events>,
    outcome: OnceLock<Outcome>,
}

struct Outcome {
    init: i32,
    frames: usize,
    cleanup_returned: bool,
    synchronous_hmd_samples: usize,
    synchronous_hmd_moved: bool,
    error: Option<&'static str>,
    safe_to_unload: bool,
}

impl Runner {
    fn run(&self, context: *mut c_void) -> Outcome {
        // SAFETY: provider and context are live and have the pinned SDK ABI.
        self.events.lock().unwrap().accepting_devices = true;
        let init = unsafe { frico_lifecycle_init(self.provider, context) };
        let mut state = self.events.lock().unwrap();
        state.accepting_devices = false;
        let devices = state.devices;
        let mut result = Outcome {
            init,
            frames: 0,
            cleanup_returned: false,
            synchronous_hmd_samples: 0,
            synchronous_hmd_moved: false,
            error: None,
            safe_to_unload: false,
        };
        if self.case == Case::MissingSettings {
            if init == INTERFACE_NOT_FOUND && devices == [0; 3] && state.error.is_none() {
                result.safe_to_unload = true;
            } else {
                result.error = Some("mandatory settings interface was not refused cleanly");
            }
            return result;
        }
        if self.case == Case::NoHardware {
            // VRInitError_Init_HmdNotFound. Never activate a fallback device.
            if init == 108 && devices == [0; 3] && state.error.is_none() {
                result.safe_to_unload = true;
            } else {
                result.error = Some("PICO-only driver failed to reject missing hardware");
            }
            return result;
        }
        if init != 0 {
            result.error = Some("real driver Init failed");
            return result;
        }
        if devices.map(|p| p != 0) != self.case.devices() {
            result.error = Some("unexpected HMD or controller registration set");
            return result;
        }
        drop(state);

        if self.case == Case::Registration {
            self.probe_registration(devices[0], &mut result);
        } else {
            self.probe_activation(devices, &mut result);
        }
        // SAFETY: successful Init, exact device set for this pin, no active driver threads.
        unsafe { frico_lifecycle_cleanup(self.provider) };
        result.cleanup_returned = true;
        result.safe_to_unload = true;
        thread::sleep(SAMPLE_INTERVAL);
        result.error = result.error.or(self.events.lock().unwrap().error);
        result
    }

    fn probe_registration(&self, hmd: usize, result: &mut Outcome) {
        let mut first = None;
        for _ in 0..3 {
            let mut pose = MaybeUninit::<Pose>::uninit();
            // SAFETY: Init registered the device, and the shim fills the whole pose.
            unsafe { frico_lifecycle_get_pose(hmd as *mut c_void, pose.as_mut_ptr()) };
            let pose = unsafe { pose.assume_init() };
            if !pose.sane() {
                result.error = Some("invalid synchronous simulated HMD pose");
                return;
            }
            let first = *first.get_or_insert(pose);
            result.synchronous_hmd_moved |= pose.moved_from(first);
            result.synchronous_hmd_samples += 1;
            self.run_frame();
            result.frames += 1;
            thread::sleep(SAMPLE_INTERVAL);
        }
        let state = self.events.lock().unwrap();
        if !result.synchronous_hmd_moved || state.polls != result.frames || state.poses != [0; 3] {
            result.error = Some("missing synchronous motion or inactive RunFrame evidence");
        }
    }

    fn probe_activation(&self, devices: [usize; 3], result: &mut Outcome) {
        for (index, device) in devices.into_iter().enumerate() {
            if device == 0 {
                continue;
            }
            self.events.lock().unwrap().active[index] = true;
            // SAFETY: Init registered this pointer, and the provider still owns it.
            let error = unsafe { frico_lifecycle_activate(device as *mut c_void, index as u32) };
            let mut state = self.events.lock().unwrap();
            if error != 0 {
                result.error = Some("real tracked-device Activate failed");
                state.active[index] = false;
                break;
            }
            state.activated[index] = true;
        }
        if result.error.is_none() {
            result.frames = self.collect_frames();
        }

        for (index, device) in devices.into_iter().enumerate().rev() {
            if self.events.lock().unwrap().active[index] {
                // SAFETY: Deactivate is called once, only on a successfully activated device.
                unsafe { frico_lifecycle_deactivate(device as *mut c_void) };
                let mut state = self.events.lock().unwrap();
                state.active[index] = false;
                state.deactivated[index] = true;
            }
        }
        let state = self.events.lock().unwrap();
        result.error = result.error.or(state.error).or_else(|| {
            let expected = self.case.devices();
            (state.activated != expected
                || state.poses[0] < 3
                || state.poses.map(|n| n > 0) != expected
                || !state.moved
                || state.polls != result.frames
                || result.frames < 2
                || !state.eye_transform
                || state.properties.map(|n| n > 0) != expected
                || (self.case != Case::HmdOnly
                    && (!state.input_requested || state.input_component_count() == 0))
                || state.deactivated != expected)
                .then_some("missing valid pose, frame, activation, or teardown evidence")
        });
    }

    fn run_frame(&self) {
        self.events.lock().unwrap().in_frame = true;
        // SAFETY: Init succeeded and the provider and its devices remain live.
        unsafe { frico_lifecycle_frame(self.provider) };
        self.events.lock().unwrap().in_frame = false;
    }

    fn collect_frames(&self) -> usize {
        let deadline = Instant::now() + SAMPLE_WINDOW;
        let mut frames = 0;
        while Instant::now() < deadline {
            self.run_frame();
            frames += 1;
            {
                let state = self.events.lock().unwrap();
                if state.error.is_some()
                    || (frames >= 2
                        && state.poses[0] >= 3
                        && state.poses.map(|n| n > 0) == self.case.devices()
                        && state.moved)
                {
                    break;
                }
            }
            thread::sleep(SAMPLE_INTERVAL);
        }
        frames
    }
}

extern "C" fn run_context(runner: *const c_void, context: *mut c_void) {
    // SAFETY: the shim invokes this synchronously with the caller's live Runner.
    let runner = unsafe { &*runner.cast::<Runner>() };
    assert!(runner.outcome.set(runner.run(context)).is_ok());
}

fn check_sandbox(case: Case) -> Result<(), String> {
    // Set SIMULATED_ENABLE even for the PICO-only negative control: a
    // simulation-capable build would select the simulated builder.
    let hands = case.devices();
    let selected = |i: usize| {
        (hands[i] || matches!(case, Case::MissingSettings | Case::NoHardware)).then(|| "wmr".into())
    };
    if !cfg!(target_arch = "aarch64")
        || env::var("FRICO_OPENVR_LIFECYCLE").as_deref() != Ok("1")
        || env::var("SIMULATED_ENABLE").as_deref() != Ok("1")
        || env::var_os("SIMULATED_LEFT") != selected(1)
        || env::var_os("SIMULATED_RIGHT") != selected(2)
    {
        return Err("use the opt-in isolated ARM64 lifecycle launcher".into());
    }
    for path in [
        "/sys",
        "/dev/dri",
        "/dev/input",
        "/dev/bus/usb",
        "/mnt",
        "/opt/steamvr",
    ] {
        if !matches!(Path::new(path).symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            return Err(format!("unexpected guest path: {path}"));
        }
    }
    Ok(())
}

fn probe(case: Case, variant: DriverVariant) -> Result<Value, String> {
    check_sandbox(case)?;
    // SAFETY: pure read-only comparison of compiled OpenVR SDK version constants.
    if !unsafe { frico_lifecycle_abi_ok() } {
        return Err("compiled OpenVR header ABI versions do not match pinned 1.16.8".into());
    }
    let verified = verify_staged_driver(DRIVER, case, variant)?;
    let library = Library::open(DRIVER)?;
    if !loader::loaded_objects()
        .iter()
        .any(|name| name.as_bytes() == DRIVER.to_bytes())
    {
        return Err("pinned guest driver path not mapped".into());
    }
    let factory = library
        .symbol(c"HmdDriverFactory")
        .map_err(|error| error.unwrap_or_else(|| "HmdDriverFactory missing".into()))?;
    let mut factory_error = 0;
    // SAFETY: dlsym returned the pinned driver's OpenVR factory export.
    let provider = unsafe { frico_lifecycle_factory(factory.as_ptr(), &mut factory_error) };
    if provider.is_null() || factory_error != 0 {
        return Err(format!("OpenVR factory refused provider: {factory_error}"));
    }
    let runner = Runner {
        case,
        provider,
        events: Mutex::new(Events::default()),
        outcome: OnceLock::new(),
    };
    // SAFETY: the shim borrows runner/events while it supplies the SDK context.
    unsafe {
        frico_lifecycle_with_context(
            (&raw const runner.events).cast(),
            case == Case::MissingSettings,
            run_context,
            (&raw const runner).cast(),
        );
    }
    let outcome = runner.outcome.get().ok_or("no SDK context outcome")?;
    // On a broken Init path, do not call into a partly initialized driver again.
    if outcome.safe_to_unload {
        library.close()?;
    }
    let state = runner.events.lock().unwrap();
    let error = outcome.error.or(state.error);
    Ok(json!({
        "case": case.name(),
        "passed": error.is_none(),
        "executed_driver_variant": verified.variant.name(),
        "executed_driver_sha256": verified.sha256,
        "executed_driver_bytes": verified.bytes,
        "activation_verified": state.activated[0] && error.is_none(),
        "error": error,
        "init_result": outcome.init,
        "devices": DEVICES.iter().zip(state.devices)
            .filter_map(|(name, pointer)| (pointer != 0).then_some(name)).collect::<Vec<_>>(),
        "activated": state.activated,
        "pose_callbacks": state.poses,
        "hmd_moved": state.moved,
        "synchronous_hmd_samples": outcome.synchronous_hmd_samples,
        "synchronous_hmd_moved": outcome.synchronous_hmd_moved,
        "eye_transform": state.eye_transform,
        "driver_input_003_requested": state.input_requested,
        "input_components": state.input_component_count(),
        "input_updates": state.input_updates,
        "run_frame_calls": outcome.frames,
        "event_polls": state.polls,
        "deactivated": state.deactivated,
        "cleanup_returned": outcome.cleanup_returned,
        "dlclose_returned": outcome.safe_to_unload,
        "driver_log": state.logs,
    }))
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (case, variant) = match args.as_slice() {
        [c, v] => {
            let case = if c == "simulated" {
                Case::Simulated
            } else if c == "hmd-only" {
                Case::HmdOnly
            } else if c == "left-only" {
                Case::LeftOnly
            } else if c == "right-only" {
                Case::RightOnly
            } else if c == "no-hardware" {
                Case::NoHardware
            } else if c == "registration" {
                Case::Registration
            } else if c == "missing-settings" {
                Case::MissingSettings
            } else {
                return ExitCode::from(2);
            };
            let variant = if v == "stock" {
                DriverVariant::Stock
            } else if v == "repaired" {
                DriverVariant::Repaired
            } else if v == "pico-only" {
                DriverVariant::PicoOnly
            } else if v == "frame-pico" {
                DriverVariant::FramePico
            } else if v == "controller-fixture" {
                DriverVariant::ControllerFixture
            } else {
                return ExitCode::from(2);
            };
            (case, variant)
        }
        _ => return ExitCode::from(2),
    };
    let result = probe(case, variant).unwrap_or_else(|error| {
        json!({
            "case": case.name(),
            "executed_driver_variant": variant.name(),
            "passed": false,
            "activation_verified": false,
            "error": error,
        })
    });
    println!("{result}");
    ExitCode::from(u8::from(result["passed"] != true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha2_digest_and_hex_match_nist_vector() {
        assert_eq!(
            format_hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn compiled_sdk_matches_pinned_interface_versions() {
        // SAFETY: pure read-only comparison of compiled OpenVR SDK version constants.
        assert!(unsafe { frico_lifecycle_abi_ok() });
    }

    #[test]
    fn optional_controller_cases_require_their_own_fixture() {
        for case in [Case::HmdOnly, Case::LeftOnly, Case::RightOnly] {
            for variant in [
                DriverVariant::Stock,
                DriverVariant::Repaired,
                DriverVariant::PicoOnly,
                DriverVariant::FramePico,
            ] {
                assert!(validate_case_variant(case, variant).is_err());
            }
            assert!(validate_case_variant(case, DriverVariant::ControllerFixture).is_ok());
        }
        assert!(validate_case_variant(Case::Simulated, DriverVariant::PicoOnly).is_err());
        assert!(validate_case_variant(Case::Simulated, DriverVariant::FramePico).is_err());
        assert!(validate_case_variant(Case::NoHardware, DriverVariant::FramePico).is_ok());
        assert!(validate_case_variant(Case::NoHardware, DriverVariant::ControllerFixture).is_err());
    }

    #[test]
    fn rust_guest_pin_rejects_stock_activation_and_modified_same_size_driver() {
        assert!(
            verify_driver_digest(
                Case::Registration,
                DriverVariant::Stock,
                STOCK_41_BYTES,
                STOCK_41_SHA256
            )
            .is_ok()
        );
        assert!(
            verify_driver_digest(
                Case::Simulated,
                DriverVariant::Repaired,
                REPAIRED_BYTES,
                REPAIRED_SHA256
            )
            .is_ok()
        );
        // Stock -41 cannot run simulated activation even with its exact pin.
        assert!(
            verify_driver_digest(
                Case::Simulated,
                DriverVariant::Stock,
                STOCK_41_BYTES,
                STOCK_41_SHA256
            )
            .is_err()
        );
        // Same-size modified ELF is refused even if caller expects repaired.
        let bad_sha = "0".repeat(64);
        assert!(
            verify_driver_digest(
                Case::Simulated,
                DriverVariant::Repaired,
                REPAIRED_BYTES,
                &bad_sha
            )
            .is_err()
        );
        // Stock bytes cannot masquerade as repaired.
        assert!(
            verify_driver_digest(
                Case::Simulated,
                DriverVariant::Repaired,
                STOCK_41_BYTES,
                STOCK_41_SHA256
            )
            .is_err()
        );
    }
}

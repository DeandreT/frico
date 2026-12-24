// SPDX-License-Identifier: MIT
//! ARM64-only VIT probe. Only the host launcher supplies its fixed mounts.

use crate::{
    abi::{self, library::Api},
    protocol::{self as wire, Result, read, require},
};
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read, Write},
    os::unix::fs::OpenOptionsExt,
    ptr::{self, NonNull},
    time::{Duration, Instant},
};

macro_rules! call {
    ($api:expr, $function:ident($($arg:expr),*)) => {{
        // SAFETY: The pinned function table defines the exact VIT ABI. At each
        // call site inputs are live locals/slices or handles owned by this probe.
        unsafe { ($api.$function)($($arg),*) }
    }};
}

fn success(code: i32, name: &str) -> Result<()> {
    require(code == 0, format!("{name} rc={code}"))
}

struct Tracker<'a> {
    api: &'a Api,
    handle: NonNull<abi::library::Tracker>,
    running: bool,
}

impl Drop for Tracker<'_> {
    fn drop(&mut self) {
        if self.running {
            call!(self.api, stop(self.handle.as_ptr()));
        }
        call!(self.api, destroy(self.handle.as_ptr()));
    }
}

impl<'a> Tracker<'a> {
    fn create(api: &'a Api, report: &mut impl Write) -> Result<Self> {
        let config = abi::Config {
            file: ptr::null(),
            cam_count: 2,
            imu_count: 1,
            show_ui: false,
        };
        let mut handle = ptr::null_mut();
        writeln!(report, "CALL vit_tracker_create")?;
        success(
            call!(api, create(&config, &mut handle)),
            "vit_tracker_create",
        )?;
        Ok(Self {
            api,
            handle: NonNull::new(handle).ok_or("VIT returned a null tracker")?,
            running: false,
        })
    }

    fn calibrate(&self, report: &mut impl Write) -> Result<()> {
        let api = self.api;
        let raw = self.handle.as_ptr();
        let mut extensions = abi::Extensions {
            has_add_camera_calibration: false,
            has_add_imu_calibration: false,
            has_pose_timing: false,
            has_pose_features: false,
        };
        success(
            call!(api, supported(raw, &mut extensions)),
            "vit_tracker_get_supported_extensions",
        )?;
        require(
            extensions.has_add_camera_calibration && extensions.has_add_imu_calibration,
            "required VIT calibration extensions not supported",
        )?;
        writeln!(report, "EXT camera_calibration=1 imu_calibration=1")?;
        success(
            call!(api, enabled(raw, &mut extensions)),
            "vit_tracker_get_enabled_extensions",
        )?;
        if !extensions.has_add_camera_calibration {
            success(
                call!(api, enable(raw, abi::CAMERA_CALIBRATION, true)),
                "enable camera calibration",
            )?;
        }
        if !extensions.has_add_imu_calibration {
            success(
                call!(api, enable(raw, abi::IMU_CALIBRATION, true)),
                "enable IMU calibration",
            )?;
        }
        let mut supported = true;
        let rc = call!(api, image_format(raw, abi::L8, &mut supported));
        writeln!(
            report,
            "FORMAT L8 rc={rc} supported={}",
            u8::from(supported)
        )?;
        for camera in 0..2 {
            let offset = if camera == 0 { -0.065 } else { 0.065 };
            let calibration = abi::CameraCalibration {
                camera_index: camera,
                width: wire::WIDTH as i32,
                height: wire::HEIGHT as i32,
                frequency: 25.0,
                fx: 375.0,
                fy: 375.0,
                cx: 319.5,
                cy: 239.5,
                model: abi::NO_DISTORTION,
                distortion_count: 0,
                distortion: [0.; 32],
                transform: [
                    1., 0., 0., offset, 0., 0., 1., 0., 0., -1., 0., 0., 0., 0., 0., 1.,
                ],
            };
            writeln!(report, "CALL vit_tracker_add_camera_calibration {camera}")?;
            success(
                call!(api, add_camera(raw, &calibration)),
                "vit_tracker_add_camera_calibration",
            )?;
            writeln!(report, "CAMERA {camera}")?;
        }
        fn calibration(noise: f64, bias: f64) -> abi::InertialCalibration {
            abi::InertialCalibration {
                transform: [1., 0., 0., 0., 1., 0., 0., 0., 1.],
                offset: [0.; 3],
                noise_std: [noise; 3],
                bias_std: [bias; 3],
            }
        }
        let calibration = abi::ImuCalibration {
            imu_index: 0,
            frequency: 200.0,
            accel: calibration(0.016, 0.001),
            gyro: calibration(0.0016, 0.0001),
        };
        writeln!(report, "CALL vit_tracker_add_imu_calibration")?;
        success(
            call!(api, add_imu(raw, &calibration)),
            "vit_tracker_add_imu_calibration",
        )?;
        writeln!(report, "IMU 0")?;
        Ok(())
    }

    fn start(&mut self, report: &mut impl Write) -> Result<()> {
        writeln!(report, "{}", wire::START)?;
        success(
            call!(self.api, start(self.handle.as_ptr())),
            "vit_tracker_start",
        )?;
        self.running = true;
        let mut live = false;
        success(
            call!(self.api, running(self.handle.as_ptr(), &mut live)),
            "vit_tracker_is_running",
        )?;
        require(live, "VIT did not enter running state")?;
        writeln!(report, "{}", wire::RUNNING)?;
        Ok(())
    }

    fn stop_and_destroy(mut self, report: &mut impl Write) -> Result<()> {
        let stopped = if self.running {
            writeln!(report, "{}", wire::STOP)?;
            self.running = false;
            let mut live = true;
            let raw = self.handle.as_ptr();
            success(call!(self.api, stop(raw)), "vit_tracker_stop")
                .and_then(|()| {
                    success(
                        call!(self.api, running(raw, &mut live)),
                        "vit_tracker_is_running after stop",
                    )
                })
                .and_then(|()| require(!live, "VIT still reports running after stop"))
                .and_then(|()| Ok(writeln!(report, "{}", wire::STOPPED)?))
        } else {
            Ok(())
        };
        writeln!(report, "{}", wire::DESTROY)?;
        drop(self);
        writeln!(report, "{}", wire::DESTROYED)?;
        stopped
    }

    fn drain(&self, report: &mut impl Write, last: &mut i64, count: &mut usize) -> Result<()> {
        loop {
            let mut pose = ptr::null_mut();
            let rc = call!(self.api, pop(self.handle.as_ptr(), &mut pose));
            if pose.is_null() {
                return success(rc, "vit_tracker_pop_pose");
            }
            let mut data = abi::PoseData {
                timestamp: 0,
                px: 0.,
                py: 0.,
                pz: 0.,
                ox: 0.,
                oy: 0.,
                oz: 0.,
                ow: 0.,
                vx: 0.,
                vy: 0.,
                vz: 0.,
            };
            let data_rc = if rc == 0 {
                call!(self.api, data(pose, &mut data))
            } else {
                rc
            };
            call!(self.api, release(pose));
            success(rc, "vit_tracker_pop_pose")?;
            success(data_rc, "vit_pose_get_data")?;
            *count += 1;
            let values = [
                data.px, data.py, data.pz, data.ox, data.oy, data.oz, data.ow, data.vx, data.vy,
                data.vz,
            ];
            require(
                *count <= wire::FRAMES
                    && data.timestamp > *last
                    && values.iter().all(|v| v.is_finite()),
                "nonfinite, stale or excessive VIT pose",
            )?;
            *last = data.timestamp;
            write!(report, "POSE {}", *last)?;
            for value in &values[..7] {
                write!(report, " {value:.8e}")?;
            }
            writeln!(report)?;
        }
    }

    fn submit(&self, input: &mut impl Read, frames: usize, report: &mut impl Write) -> Result<()> {
        let mut images = [vec![0; wire::PIXELS], vec![0; wire::PIXELS]];
        let mut last = 0;
        let mut released = 0;
        let mut imu_count = 0;
        for frame in 0..frames {
            let timestamp = i64::from_le_bytes(read(input)?);
            let count = u32::from_le_bytes(read(input)?) as usize;
            require(
                timestamp == wire::stamp(frame) && count == if frame == 0 { 9 } else { 8 },
                format!("invalid fixture frame {frame}"),
            )?;
            for index in 0..count {
                let timestamp = i64::from_le_bytes(read(input)?);
                let mut values = [0.; 6];
                for value in &mut values {
                    *value = f32::from_le_bytes(read(input)?);
                }
                require(
                    timestamp == wire::imu_at(frame, index) && values.iter().all(|v| v.is_finite()),
                    format!("invalid fixture IMU at frame {frame}"),
                )?;
                let [ax, ay, az, wx, wy, wz] = values;
                let sample = abi::Imu {
                    timestamp,
                    ax,
                    ay,
                    az,
                    wx,
                    wy,
                    wz,
                };
                success(
                    call!(self.api, push_imu(self.handle.as_ptr(), &sample)),
                    "vit_tracker_push_imu_sample",
                )?;
                imu_count += 1;
            }
            for (camera, pixels) in images.iter_mut().enumerate() {
                input.read_exact(pixels)?;
                let sample = abi::Image {
                    cam_index: camera as u32,
                    timestamp,
                    data: pixels.as_mut_ptr(),
                    width: wire::WIDTH as u32,
                    height: wire::HEIGHT as u32,
                    stride: wire::WIDTH as u32,
                    size: wire::PIXELS as u32,
                    format: abi::L8,
                    mask_count: 0,
                    masks: ptr::null_mut(),
                };
                success(
                    call!(self.api, push_img(self.handle.as_ptr(), &sample)),
                    "vit_tracker_push_img_sample",
                )?;
            }
            // Never advance the fixture clock while Basalt is still processing this pair.
            let deadline = Instant::now() + Duration::from_millis(2500);
            loop {
                self.drain(report, &mut last, &mut released)?;
                if last >= timestamp - wire::TOLERANCE as i64 {
                    break;
                }
                require(
                    Instant::now() < deadline,
                    format!("pose deadline frame={frame} expected={timestamp} last={last}"),
                )?;
                std::thread::sleep(Duration::from_millis(3));
            }
        }
        if frames == wire::FRAMES {
            require(input.read(&mut [0])? == 0, "trailing fixture bytes")?;
        }
        self.drain(report, &mut last, &mut released)?;
        writeln!(
            report,
            "INPUT frames={} imu={imu_count} poses_released={released} wait_limits=0",
            frames * 2
        )?;
        require(
            released == frames,
            "VIT pose release count disagrees with input",
        )
    }
}

fn run(frames: usize, report: &mut impl Write) -> Result<()> {
    let mut input = BufReader::new(File::open("/input.bin")?);
    require(
        read::<12>(&mut input)? == wire::FIXTURE_HEADER,
        "wrong fixture header",
    )?;
    let api = Api::open()?;
    let (mut major, mut minor, mut patch) = (0, 0, 0);
    success(
        call!(api, version(&mut major, &mut minor, &mut patch)),
        "vit_api_get_version",
    )?;
    writeln!(report, "VIT {major}.{minor}.{patch}")?;
    require(
        [major, minor, patch] == abi::VERSION,
        "VIT version does not match pinned header",
    )?;
    let mut tracker = Tracker::create(&api, report)?;
    let outcome = tracker
        .calibrate(report)
        .and_then(|()| tracker.start(report))
        .and_then(|()| tracker.submit(&mut input, frames, report));
    if let Err(ref error) = outcome {
        writeln!(report, "FAIL {error}")?;
    }
    let shutdown = tracker.stop_and_destroy(report);
    if let Err(ref error) = shutdown {
        writeln!(report, "FAIL {error}")?;
    }
    outcome.and(shutdown)
}

pub fn main() -> Result<bool> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let frames = match args.as_slice() {
        [mode] if mode == "lifecycle" => wire::PREFLIGHT_FRAMES,
        [mode] if mode == "score" => wire::FRAMES,
        _ => return Err("invalid ARM64 probe mode".into()),
    };
    require(
        std::env::var("PICO4_BASALT_VIO_CONFIG").as_deref() == Ok("/pico4-vio.json"),
        "missing isolated VIO configuration",
    )?;
    let mut report = OpenOptions::new()
        .write(true)
        .custom_flags(abi::REPORT_NOFOLLOW)
        .open("/report")?;
    let outcome = run(frames, &mut report);
    if let Err(ref error) = outcome {
        writeln!(report, "FAIL {error}")?;
    }
    report.flush()?;
    outcome.map(|()| true)
}

// SPDX-License-Identifier: MIT
//! Read-only Linux hardware telemetry and V4L2 video capability drivers for PICO 4.
//!
//! This domain module provides strictly read-only inspection surfaces:
//! - [`inspect`]: confined `openat2` (`RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`)
//!   telemetry inspection of devicetree identity (`pico,phoenix` + `qcom,sm8250`),
//!   CPU/GPU TSENS thermal zones, PM8150B battery telemetry, `pico4-panel`
//!   backlight, and DRM/DSI display connectors under an explicit `--root`.
//! - [`video`]: strictly read-only V4L2 capability/format/frame-size probing of
//!   an explicit canonical `/dev/video<N>` character device (`major == 81`) via
//!   `VIDIOC_QUERYCAP`, `VIDIOC_ENUM_FMT`, and `VIDIOC_ENUM_FRAMESIZES` without
//!   buffer allocation, control mutation, or frame streaming.
//! - [`registration`]: confined camera, audio and radio registration evidence
//!   from an explicitly supplied offline sysfs snapshot.
//! - `usb`: bounded, opt-in Linux USB interface observation on one explicit connector.

pub mod registration;
pub mod sysfs;
#[cfg(target_os = "linux")]
pub mod usb;
pub mod video;

use std::path::PathBuf;

use clap::Args;

use crate::common::FricoError;

pub use sysfs::{
    BacklightSummary, BatteryChargeStatus, BatteryHealth, BatterySummary, BoardIdentityStatus,
    BoardIdentitySummary, DeviceTreeSource, DisplaySummary, HardwareInspectStatus, HardwareIssue,
    HardwareReport, ThermalSummary, ThermalZoneReading,
};
pub use video::{
    V4l2BufferType, VideoCapabilityFlags, VideoDriverClass, VideoDriverRole, VideoFormatSummary,
    VideoFrameSizeSummary, VideoInspectStatus, VideoReport,
};

/// CLI arguments for `frico-rs hardware inspect --root <ROOT>`.
#[derive(Debug, Clone, Args)]
pub struct InspectArgs {
    /// Explicit root directory containing proc/device-tree and sys/class subtrees.
    #[arg(long)]
    pub root: PathBuf,
}

/// CLI arguments for `frico-rs hardware video --device <DEVICE>`.
#[derive(Debug, Clone, Args)]
pub struct VideoArgs {
    /// Explicit canonical Linux `/dev/video<N>` character device path.
    #[arg(long)]
    pub device: PathBuf,
}

/// Inspect PICO 4 devicetree identity, thermal, battery, backlight, and DRM/DSI
/// sysfs telemetry strictly read-only beneath `args.root`.
pub fn inspect(args: &InspectArgs) -> Result<HardwareReport, FricoError> {
    sysfs::inspect_root(&args.root)
}

/// Probe an explicit Linux `/dev/video<N>` character device strictly read-only
/// for V4L2 capabilities, pixel formats, and bounded frame sizes.
pub fn video(args: &VideoArgs) -> Result<VideoReport, FricoError> {
    video::inspect_device(&args.device)
}

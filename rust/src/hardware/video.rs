// SPDX-License-Identifier: MIT
//! Strictly read-only Linux V4L2 video capability driver for PICO 4.
//!
//! Accepts only explicit canonical `/dev/video<N>` paths, opens nodes with
//! `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` beneath `/dev`, and
//! verifies `S_IFCHR` + `major == 81` (`VIDEO_MAJOR`) via `fstat` BEFORE
//! issuing any `ioctl`.
//!
//! Only three read-only V4L2 capability/enumeration queries exist in this
//! module: `VIDIOC_QUERYCAP`, `VIDIOC_ENUM_FMT`, and `VIDIOC_ENUM_FRAMESIZES`.
//! Buffer allocation, format setting, control writes, and streaming ioctls are
//! intentionally omitted.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, fstat, major, minor, openat2};
use rustix::io::Errno;
use rustix::ioctl::{Opcode, Updater, ioctl, opcode};
use serde::Serialize;

use crate::common::{FricoError, TextRender};
use crate::hardware::sysfs::HardwareIssue;

/// Schema version for [`VideoReport`].
pub const VIDEO_REPORT_SCHEMA_VERSION: u32 = 1;

/// Linux V4L2 character device major number (`VIDEO_MAJOR` in `<linux/major.h>`).
pub const VIDEO_MAJOR: u32 = 81;
/// Maximum accepted `/dev/video<N>` index (256 Linux V4L2 minor slots `0..=255`).
pub const MAX_VIDEO_DEVICE_INDEX: u32 = 255;

/// Upper bound on `VIDIOC_ENUM_FMT` entries read per buffer type.
pub const MAX_ENUM_FORMATS: u32 = 64;
/// Upper bound on unique pixel formats probed with `VIDIOC_ENUM_FRAMESIZES`.
pub const MAX_FRAMESIZE_FORMATS: usize = 64;
/// Upper bound on `VIDIOC_ENUM_FRAMESIZES` entries read per pixel format.
pub const MAX_ENUM_FRAMESIZES: u32 = 32;

// V4L2 capability bits from `<linux/videodev2.h>`.
/// Single-planar video capture capability (`V4L2_CAP_VIDEO_CAPTURE`).
pub const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
/// Single-planar video output capability (`V4L2_CAP_VIDEO_OUTPUT`).
pub const V4L2_CAP_VIDEO_OUTPUT: u32 = 0x0000_0002;
/// Multi-planar video capture capability (`V4L2_CAP_VIDEO_CAPTURE_MPLANE`).
pub const V4L2_CAP_VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
/// Multi-planar video output capability (`V4L2_CAP_VIDEO_OUTPUT_MPLANE`).
pub const V4L2_CAP_VIDEO_OUTPUT_MPLANE: u32 = 0x0000_2000;
/// Multi-planar memory-to-memory codec capability (`V4L2_CAP_VIDEO_M2M_MPLANE`).
pub const V4L2_CAP_VIDEO_M2M_MPLANE: u32 = 0x0000_4000;
/// Single-planar memory-to-memory capability (`V4L2_CAP_VIDEO_M2M`).
pub const V4L2_CAP_VIDEO_M2M: u32 = 0x0000_8000;
/// Metadata capture capability (`V4L2_CAP_META_CAPTURE`).
pub const V4L2_CAP_META_CAPTURE: u32 = 0x0080_0000;
/// Streaming I/O capability (`V4L2_CAP_STREAMING`).
pub const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
/// Media-controller-centric I/O capability (`V4L2_CAP_IO_MC`).
pub const V4L2_CAP_IO_MC: u32 = 0x2000_0000;
/// Indicates `v4l2_capability.device_caps` holds the node-specific caps (`V4L2_CAP_DEVICE_CAPS`).
pub const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

// V4L2 buffer types from `<linux/videodev2.h>`.
/// `V4L2_BUF_TYPE_VIDEO_CAPTURE`.
pub const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
/// `V4L2_BUF_TYPE_VIDEO_OUTPUT`.
pub const V4L2_BUF_TYPE_VIDEO_OUTPUT: u32 = 2;
/// `V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE`.
pub const V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE: u32 = 9;
/// `V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE`.
pub const V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE: u32 = 10;
/// `V4L2_BUF_TYPE_META_CAPTURE`.
pub const V4L2_BUF_TYPE_META_CAPTURE: u32 = 13;

// V4L2 format description flags from `<linux/videodev2.h>`.
/// `V4L2_FMT_FLAG_COMPRESSED`.
pub const V4L2_FMT_FLAG_COMPRESSED: u32 = 0x0001;
/// `V4L2_FMT_FLAG_EMULATED`.
pub const V4L2_FMT_FLAG_EMULATED: u32 = 0x0002;
/// `V4L2_FMT_FLAG_CONTINUOUS_BYTESTREAM`.
pub const V4L2_FMT_FLAG_CONTINUOUS_BYTESTREAM: u32 = 0x0004;
/// `V4L2_FMT_FLAG_DYN_RESOLUTION`.
pub const V4L2_FMT_FLAG_DYN_RESOLUTION: u32 = 0x0008;

// V4L2 frame size enumeration types from `<linux/videodev2.h>`.
/// `V4L2_FRMSIZE_TYPE_DISCRETE`.
pub const V4L2_FRMSIZE_TYPE_DISCRETE: u32 = 1;
/// `V4L2_FRMSIZE_TYPE_CONTINUOUS`.
pub const V4L2_FRMSIZE_TYPE_CONTINUOUS: u32 = 2;
/// `V4L2_FRMSIZE_TYPE_STEPWISE`.
pub const V4L2_FRMSIZE_TYPE_STEPWISE: u32 = 3;

/// Construct a standard little-endian V4L2 FourCC pixel format constant.
pub const fn v4l2_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_le_bytes([a, b, c, d])
}

/// 10-bit packed monochrome format used by PICO 4 OV7251 tracking cameras (`Y10P`).
pub const FOURCC_Y10P: u32 = v4l2_fourcc(b'Y', b'1', b'0', b'P');
/// 10-bit unpacked monochrome format (`Y10 `).
pub const FOURCC_Y10: u32 = v4l2_fourcc(b'Y', b'1', b'0', b' ');
/// 8-bit monochrome format (`GREY`).
pub const FOURCC_GREY: u32 = v4l2_fourcc(b'G', b'R', b'E', b'Y');
/// Expected OV7251 tracking frame width on PICO 4 (`640`).
pub const PICO4_OV7251_WIDTH: u32 = 640;
/// Expected OV7251 tracking frame height on PICO 4 (`481`: 480 active + 1 embedded metadata row).
pub const PICO4_OV7251_HEIGHT: u32 = 481;

/// Linux kernel UAPI `struct v4l2_capability` (104 bytes, 4-byte aligned on x86_64 and aarch64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4l2Capability {
    /// Driver name (NUL-terminated ASCII).
    pub driver: [u8; 16],
    /// Card label (redacted from output).
    pub card: [u8; 32],
    /// Bus topology string (redacted from output).
    pub bus_info: [u8; 32],
    /// Kernel version encoded as `(major << 16) | (minor << 8) | patch`.
    pub version: u32,
    /// Capabilities of the overall physical device.
    pub capabilities: u32,
    /// Capabilities specific to the opened device node when `V4L2_CAP_DEVICE_CAPS` is set.
    pub device_caps: u32,
    /// Reserved kernel fields.
    pub reserved: [u32; 3],
}

impl V4l2Capability {
    /// Create a fully zero-initialized `v4l2_capability` structure.
    pub const fn zeroed() -> Self {
        Self {
            driver: [0; 16],
            card: [0; 32],
            bus_info: [0; 32],
            version: 0,
            capabilities: 0,
            device_caps: 0,
            reserved: [0; 3],
        }
    }
}

/// Linux kernel UAPI `struct v4l2_fmtdesc` (64 bytes, 4-byte aligned on x86_64 and aarch64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4l2FmtDesc {
    /// Enumeration index (`0, 1, ...`).
    pub index: u32,
    /// V4L2 buffer type (`V4L2_BUF_TYPE_*`).
    pub buf_type: u32,
    /// Format flags (`V4L2_FMT_FLAG_*`).
    pub flags: u32,
    /// Driver human-readable description (redacted from output).
    pub description: [u8; 32],
    /// Pixel format FourCC identifier.
    pub pixelformat: u32,
    /// Optional media bus code.
    pub mbus_code: u32,
    /// Reserved kernel fields.
    pub reserved: [u32; 3],
}

impl V4l2FmtDesc {
    /// Create a fully zero-initialized `v4l2_fmtdesc` structure.
    pub const fn zeroed() -> Self {
        Self {
            index: 0,
            buf_type: 0,
            flags: 0,
            description: [0; 32],
            pixelformat: 0,
            mbus_code: 0,
            reserved: [0; 3],
        }
    }
}

/// Linux kernel UAPI `struct v4l2_frmsizeenum` (44 bytes, 4-byte aligned on x86_64 and aarch64).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4l2FrmSizeEnum {
    /// Enumeration index (`0, 1, ...`).
    pub index: u32,
    /// Pixel format FourCC queried.
    pub pixel_format: u32,
    /// Frame size type (`V4L2_FRMSIZE_TYPE_*`).
    pub frmsize_type: u32,
    /// Union payload: discrete `[width, height, ..]` or stepwise
    /// `[min_w, max_w, step_w, min_h, max_h, step_h]`.
    pub size_data: [u32; 6],
    /// Reserved kernel fields.
    pub reserved: [u32; 2],
}

impl V4l2FrmSizeEnum {
    /// Create a fully zero-initialized `v4l2_frmsizeenum` structure.
    pub const fn zeroed() -> Self {
        Self {
            index: 0,
            pixel_format: 0,
            frmsize_type: 0,
            size_data: [0; 6],
            reserved: [0; 2],
        }
    }
}

/// `VIDIOC_QUERYCAP = _IOR('V', 0, struct v4l2_capability)` (`0x80685600` on x86_64 and aarch64).
pub const VIDIOC_QUERYCAP: Opcode = opcode::read::<V4l2Capability>(b'V', 0);
/// `VIDIOC_ENUM_FMT = _IOWR('V', 2, struct v4l2_fmtdesc)` (`0xC0405602` on x86_64 and aarch64).
pub const VIDIOC_ENUM_FMT: Opcode = opcode::read_write::<V4l2FmtDesc>(b'V', 2);
/// `VIDIOC_ENUM_FRAMESIZES = _IOWR('V', 74, struct v4l2_frmsizeenum)` (`0xC02C564A` on x86_64 and aarch64).
pub const VIDIOC_ENUM_FRAMESIZES: Opcode = opcode::read_write::<V4l2FrmSizeEnum>(b'V', 74);

const _: () = {
    assert!(core::mem::size_of::<V4l2Capability>() == 104);
    assert!(core::mem::align_of::<V4l2Capability>() == 4);
    assert!(core::mem::size_of::<V4l2FmtDesc>() == 64);
    assert!(core::mem::align_of::<V4l2FmtDesc>() == 4);
    assert!(core::mem::size_of::<V4l2FrmSizeEnum>() == 44);
    assert!(core::mem::align_of::<V4l2FrmSizeEnum>() == 4);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(target_env = "musl")
    ))]
    {
        assert!(VIDIOC_QUERYCAP == 0x8068_5600);
        assert!(VIDIOC_ENUM_FMT == 0xC040_5602);
        assert!(VIDIOC_ENUM_FRAMESIZES == 0xC02C_564A);
    }
};

/// Sanitized transport-layer error classification for read-only V4L2 queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V4l2Errno {
    /// `EINVAL`: end of enumeration or unsupported buffer type/pixel format.
    Inval,
    /// `ENOTTY` / `EOPNOTSUPP`: ioctl not implemented by this device node.
    NotTty,
    /// `EACCES` / `EPERM`: insufficient permissions.
    Permission,
    /// `EBUSY` / `EAGAIN`: device temporarily busy.
    Busy,
    /// `ENODEV` / `ENXIO`: device disappeared or unbound.
    NoDev,
    /// `EIO`: driver I/O fault.
    Io,
    /// Any other sanitized kernel errno.
    Other,
}

impl V4l2Errno {
    fn from_errno(err: Errno) -> Self {
        match err {
            Errno::INVAL => Self::Inval,
            Errno::NOTTY | Errno::OPNOTSUPP => Self::NotTty,
            Errno::ACCESS | Errno::PERM => Self::Permission,
            Errno::BUSY | Errno::AGAIN => Self::Busy,
            Errno::NODEV | Errno::NXIO => Self::NoDev,
            Errno::IO => Self::Io,
            _ => Self::Other,
        }
    }
}

/// Strictly read-only V4L2 query transport abstraction (enables hardware-free testing).
pub trait V4l2Transport {
    /// Execute read-only `VIDIOC_QUERYCAP`.
    fn querycap(&self) -> Result<V4l2Capability, V4l2Errno>;

    /// Execute read-only `VIDIOC_ENUM_FMT` for `(index, buf_type)`.
    /// Returns `Ok(None)` when the driver signals end-of-list via `EINVAL`.
    fn enum_fmt(&self, index: u32, buf_type: u32) -> Result<Option<V4l2FmtDesc>, V4l2Errno>;

    /// Execute read-only `VIDIOC_ENUM_FRAMESIZES` for `(index, pixel_format)`.
    /// Returns `Ok(None)` when the driver signals end-of-list via `EINVAL` or unsupported via `ENOTTY`.
    fn enum_framesizes(
        &self,
        index: u32,
        pixel_format: u32,
    ) -> Result<Option<V4l2FrmSizeEnum>, V4l2Errno>;
}

/// Verified character-device node identity returned prior to issuing any ioctl.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoDeviceNodeInfo {
    /// Canonical `/dev/video<N>` index `N`.
    pub device_index: u32,
    /// Verified Linux major device number (must equal `81`).
    pub major: u32,
    /// Verified Linux minor device number.
    pub minor: u32,
}

/// Overall assessment status for [`VideoReport`].
///
/// Qualcomm V4L2 driver names (`qcom-venus`, `qcom-camss`) are shared across
/// many SM8250 and Qualcomm Linux devices; no status here claims PICO 4 headset
/// identity or physical sensor identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoInspectStatus {
    /// Recognized Qualcomm video driver (`qcom-venus` or `qcom-camss`) completed
    /// bounded read-only queries with expected capabilities and compatible formats.
    /// Does not prove PICO 4 headset or physical sensor identity.
    RecognizedDriverCapabilities,
    /// Recognized driver name (`qcom-venus` or `qcom-camss`), but queries were
    /// incomplete or required capabilities/tracking-compatible format envelope
    /// were unconfirmed.
    InconclusiveDriverCapabilities,
    /// Device responded to V4L2 `VIDIOC_QUERYCAP`, but its driver is neither
    /// `qcom-venus` nor `qcom-camss`.
    UnrelatedOrUnsupportedDriver,
}

/// Privacy-safe closed classification of `v4l2_capability.driver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoDriverClass {
    /// Qualcomm Venus hardware video codec (`qcom-venus`, verified in pinned `vdec.c`/`venc.c`).
    QcomVenus,
    /// Qualcomm CAMSS camera subsystem (`qcom-camss`, verified in pinned `camss-video.c`).
    QcomCamss,
    /// Any other driver identifier (raw string redacted).
    OtherRedacted,
}

/// Recognized Linux driver role for the inspected V4L2 node (not headset-specific).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoDriverRole {
    /// Qualcomm Venus M2M video decoder/encoder (`CONFIG_VIDEO_QCOM_VENUS`).
    QualcommVenusCodec,
    /// Qualcomm CAMSS media-controller camera capture DMA node (`CONFIG_VIDEO_QCOM_CAMSS`).
    QualcommCamssCapture,
    /// Unrelated or unsupported V4L2 driver.
    UnrelatedOrUnsupported,
}

/// Typed V4L2 buffer queue class enumerated via `VIDIOC_ENUM_FMT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V4l2BufferType {
    /// `V4L2_BUF_TYPE_VIDEO_CAPTURE` (1).
    VideoCapture,
    /// `V4L2_BUF_TYPE_VIDEO_OUTPUT` (2).
    VideoOutput,
    /// `V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE` (9).
    VideoCaptureMplane,
    /// `V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE` (10).
    VideoOutputMplane,
    /// `V4L2_BUF_TYPE_META_CAPTURE` (13).
    MetaCapture,
}

impl V4l2BufferType {
    const fn as_u32(self) -> u32 {
        match self {
            Self::VideoCapture => V4L2_BUF_TYPE_VIDEO_CAPTURE,
            Self::VideoOutput => V4L2_BUF_TYPE_VIDEO_OUTPUT,
            Self::VideoCaptureMplane => V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
            Self::VideoOutputMplane => V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE,
            Self::MetaCapture => V4L2_BUF_TYPE_META_CAPTURE,
        }
    }
}

/// Decoded boolean capability flags from `effective_caps_raw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VideoCapabilityFlags {
    /// `V4L2_CAP_VIDEO_CAPTURE`.
    pub video_capture: bool,
    /// `V4L2_CAP_VIDEO_OUTPUT`.
    pub video_output: bool,
    /// `V4L2_CAP_VIDEO_CAPTURE_MPLANE`.
    pub video_capture_mplane: bool,
    /// `V4L2_CAP_VIDEO_OUTPUT_MPLANE`.
    pub video_output_mplane: bool,
    /// `V4L2_CAP_VIDEO_M2M`.
    pub video_m2m: bool,
    /// `V4L2_CAP_VIDEO_M2M_MPLANE`.
    pub video_m2m_mplane: bool,
    /// `V4L2_CAP_META_CAPTURE`.
    pub meta_capture: bool,
    /// `V4L2_CAP_STREAMING`.
    pub streaming: bool,
    /// `V4L2_CAP_IO_MC`.
    pub io_mc: bool,
}

/// Decoded frame size entry from `VIDIOC_ENUM_FRAMESIZES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VideoFrameSizeSummary {
    /// Fixed discrete frame dimensions.
    Discrete {
        /// Width in pixels.
        width: u32,
        /// Height in pixels.
        height: u32,
    },
    /// Stepwise or continuous dimension range.
    Stepwise {
        /// Minimum width in pixels.
        min_width: u32,
        /// Maximum width in pixels.
        max_width: u32,
        /// Width step increment in pixels.
        step_width: u32,
        /// Minimum height in pixels.
        min_height: u32,
        /// Maximum height in pixels.
        max_height: u32,
        /// Height step increment in pixels.
        step_height: u32,
        /// True when driver reported `V4L2_FRMSIZE_TYPE_CONTINUOUS`.
        continuous: bool,
    },
}

impl VideoFrameSizeSummary {
    fn contains_dimensions(&self, width: u32, height: u32) -> bool {
        match *self {
            Self::Discrete {
                width: w,
                height: h,
            } => w == width && h == height,
            Self::Stepwise {
                min_width,
                max_width,
                step_width,
                min_height,
                max_height,
                step_height,
                continuous,
            } => {
                if width < min_width
                    || width > max_width
                    || height < min_height
                    || height > max_height
                {
                    return false;
                }
                if continuous {
                    return true;
                }
                let sw = step_width.max(1);
                let sh = step_height.max(1);
                (width - min_width).is_multiple_of(sw) && (height - min_height).is_multiple_of(sh)
            }
        }
    }
}

/// Privacy-safe summary of one enumerated V4L2 format (raw `description` redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VideoFormatSummary {
    /// Buffer queue type that advertised this format.
    pub buf_type: V4l2BufferType,
    /// Raw 32-bit V4L2 pixel format FourCC value.
    pub pixelformat_raw: u32,
    /// Printable 4-character ASCII FourCC label.
    pub pixelformat_fourcc: String,
    /// True if `V4L2_PIX_FMT_FLAG_BE` (bit 31) is set.
    pub big_endian: bool,
    /// True if `V4L2_FMT_FLAG_COMPRESSED` is set.
    pub compressed: bool,
    /// True if `V4L2_FMT_FLAG_EMULATED` is set.
    pub emulated: bool,
    /// True if `V4L2_FMT_FLAG_CONTINUOUS_BYTESTREAM` is set.
    pub continuous_bytestream: bool,
    /// True if `V4L2_FMT_FLAG_DYN_RESOLUTION` is set.
    pub dyn_resolution: bool,
    /// Optional media bus code reported by the driver.
    pub mbus_code: u32,
    /// Bounded frame sizes reported for this pixel format, if supported.
    pub frame_sizes: Vec<VideoFrameSizeSummary>,
}

/// Complete read-only Linux V4L2 video capability report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VideoReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Overall verdict (`recognized_driver_capabilities` -> exit 0;
    /// `inconclusive_driver_capabilities` / `unrelated_or_unsupported_driver` -> exit 2).
    pub status: VideoInspectStatus,
    /// Canonical `/dev/video<N>` index `N` (raw path string is not echoed).
    pub device_index: u32,
    /// Verified character device major number (`81`).
    pub major: u32,
    /// Verified character device minor number.
    pub minor: u32,
    /// Closed privacy-safe driver classification (`qcom_venus`, `qcom_camss`, or `other_redacted`).
    pub driver_class: VideoDriverClass,
    /// Recognized Linux driver role (not headset-specific).
    pub driver_role: VideoDriverRole,
    /// Kernel version tuple `[major, minor, patch]` from `VIDIOC_QUERYCAP`.
    pub kernel_version: [u8; 3],
    /// Raw `v4l2_capability.capabilities` bitmask.
    pub capabilities_raw: u32,
    /// Raw `v4l2_capability.device_caps` bitmask.
    pub device_caps_raw: u32,
    /// Active capability bitmask (`device_caps` when `V4L2_CAP_DEVICE_CAPS` is set).
    pub effective_caps_raw: u32,
    /// True when `V4L2_CAP_DEVICE_CAPS` was advertised.
    pub has_device_caps_flag: bool,
    /// Decoded capability flags.
    pub capability_flags: VideoCapabilityFlags,
    /// Enumerated pixel formats and optional bounded frame sizes.
    pub formats: Vec<VideoFormatSummary>,
    /// True only when all read-only format and frame-size queries completed without transport errors or truncation.
    pub query_complete: bool,
    /// True if format enumeration reached `MAX_ENUM_FORMATS` for any buffer type.
    pub formats_truncated: bool,
    /// True if frame-size enumeration reached `MAX_ENUM_FRAMESIZES` or `MAX_FRAMESIZE_FORMATS`.
    pub framesizes_truncated: bool,
    /// True if `qcom-venus` completed queries with M2M + streaming and both capture and output formats.
    pub venus_m2m_capabilities_present: bool,
    /// True if `qcom-camss` advertised monochrome `Y10P`/`Y10 `/`GREY` with a `640x481`-compatible
    /// frame-size envelope. Confirms DMA format/dimension compatibility only, not physical sensor identity.
    pub tracking_format_and_dimensions_compatible: bool,
    /// Always `false`: V4L2 driver names are shared across many SM8250 devices and do not prove PICO 4 identity.
    pub headset_identity_proven: bool,
    /// Always `false`: `/dev/videoN` queries cannot prove physical sensor identity on a media-controller pipeline.
    pub sensor_identity_proven: bool,
    /// Always `true`: only `VIDIOC_QUERYCAP`, `VIDIOC_ENUM_FMT`, and `VIDIOC_ENUM_FRAMESIZES` are supported.
    pub read_only_query_only: bool,
    /// Always `false`: no format, control, buffer, or device state was mutated.
    pub hardware_mutated: bool,
    /// Always `false`: streaming and capture were never initiated.
    pub streaming_started: bool,
    /// Always `false`: capability probing never authorizes installation.
    pub installation_allowed: bool,
    /// Blocking reasons preventing a `recognized_driver_capabilities` verdict.
    pub blockers: Vec<HardwareIssue>,
    /// Non-blocking operational notes and boundaries.
    pub warnings: Vec<HardwareIssue>,
}

impl TextRender for VideoReport {
    fn render_text(&self) -> String {
        let mut out = String::new();
        let status_label = match self.status {
            VideoInspectStatus::RecognizedDriverCapabilities => "recognized_driver_capabilities",
            VideoInspectStatus::InconclusiveDriverCapabilities => {
                "inconclusive_driver_capabilities"
            }
            VideoInspectStatus::UnrelatedOrUnsupportedDriver => "unrelated_or_unsupported_driver",
        };
        let driver_label = match self.driver_class {
            VideoDriverClass::QcomVenus => "qcom_venus",
            VideoDriverClass::QcomCamss => "qcom_camss",
            VideoDriverClass::OtherRedacted => "other_redacted",
        };
        let role_label = match self.driver_role {
            VideoDriverRole::QualcommVenusCodec => "qualcomm_venus_codec",
            VideoDriverRole::QualcommCamssCapture => "qualcomm_camss_capture",
            VideoDriverRole::UnrelatedOrUnsupported => "unrelated_or_unsupported",
        };
        let _ = writeln!(out, "Video Capability Inspection: {status_label}");
        let _ = writeln!(
            out,
            "Node: video_index={}, char_dev={}:{}, driver={driver_label}, role={role_label}, kernel={}.{}.{}",
            self.device_index,
            self.major,
            self.minor,
            self.kernel_version[0],
            self.kernel_version[1],
            self.kernel_version[2],
        );
        let _ = writeln!(
            out,
            "Capabilities: effective=0x{:08x} (capture={}, capture_mplane={}, output_mplane={}, m2m={}, m2m_mplane={}, streaming={}, io_mc={})",
            self.effective_caps_raw,
            self.capability_flags.video_capture,
            self.capability_flags.video_capture_mplane,
            self.capability_flags.video_output_mplane,
            self.capability_flags.video_m2m,
            self.capability_flags.video_m2m_mplane,
            self.capability_flags.streaming,
            self.capability_flags.io_mc,
        );
        let _ = writeln!(
            out,
            "Formats: {} enumerated (query_complete={}, venus_m2m={}, tracking_fmt_dims_compat={}, formats_truncated={}, framesizes_truncated={})",
            self.formats.len(),
            self.query_complete,
            self.venus_m2m_capabilities_present,
            self.tracking_format_and_dimensions_compatible,
            self.formats_truncated,
            self.framesizes_truncated,
        );
        let _ = writeln!(
            out,
            "Boundaries: headset_identity_proven=false, sensor_identity_proven=false, read_only_query_only=true, hardware_mutated=false, streaming_started=false, installation_allowed=false"
        );
        if !self.blockers.is_empty() {
            let _ = writeln!(out, "Blockers ({}):", self.blockers.len());
            for issue in &self.blockers {
                let _ = writeln!(out, "  - [{}] {}", issue.code, issue.message);
            }
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out, "Warnings ({}):", self.warnings.len());
            for issue in &self.warnings {
                let _ = writeln!(out, "  - [{}] {}", issue.code, issue.message);
            }
        }
        out
    }

    fn exit_code(&self) -> u8 {
        match self.status {
            VideoInspectStatus::RecognizedDriverCapabilities => 0,
            VideoInspectStatus::InconclusiveDriverCapabilities
            | VideoInspectStatus::UnrelatedOrUnsupportedDriver => 2,
        }
    }
}

/// Validate and parse an explicit canonical `/dev/video<N>` path without touching the filesystem.
pub fn parse_video_device_path(path: &Path) -> Result<u32, FricoError> {
    let Some(raw) = path.to_str() else {
        return Err(FricoError::new(
            "invalid_video_device_path",
            "video device path must be valid UTF-8 in canonical /dev/video<N> form",
        ));
    };
    let Some(suffix) = raw.strip_prefix("/dev/video") else {
        return Err(FricoError::new(
            "invalid_video_device_path",
            "video device path must be an explicit canonical /dev/video<N> node",
        ));
    };
    if suffix.is_empty()
        || suffix.len() > 5
        || !suffix.bytes().all(|b| b.is_ascii_digit())
        || (suffix.len() > 1 && suffix.starts_with('0'))
    {
        return Err(FricoError::new(
            "invalid_video_device_path",
            "video device index must be a canonical non-negative integer without leading zeros",
        ));
    }
    let Ok(index) = suffix.parse::<u32>() else {
        return Err(FricoError::new(
            "invalid_video_device_path",
            "video device index out of valid range",
        ));
    };
    if index > MAX_VIDEO_DEVICE_INDEX {
        return Err(FricoError::new(
            "invalid_video_device_path",
            "video device index exceeds Linux V4L2 minor range (0..=255)",
        ));
    }
    Ok(index)
}

/// Verify an already-open file descriptor is a Linux V4L2 character device (`major == 81`).
pub fn validate_video_node_fd(
    fd: BorrowedFd<'_>,
    device_index: u32,
) -> Result<VideoDeviceNodeInfo, FricoError> {
    let stat = fstat(fd).map_err(|_| {
        FricoError::new(
            "video_device_stat_failed",
            "failed to stat opened video device descriptor",
        )
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::CharacterDevice {
        return Err(FricoError::new(
            "video_device_not_char_node",
            "target node is not a Linux character device",
        ));
    }
    let dev_major = major(stat.st_rdev);
    if dev_major != VIDEO_MAJOR {
        return Err(FricoError::new(
            "video_device_wrong_major",
            "character device major number does not match Linux V4L2 (81)",
        ));
    }
    Ok(VideoDeviceNodeInfo {
        device_index,
        major: dev_major,
        minor: minor(stat.st_rdev),
    })
}

fn open_verified_video_device(device: &Path) -> Result<(OwnedFd, VideoDeviceNodeInfo), FricoError> {
    let device_index = parse_video_device_path(device)?;
    let leaf = format!("video{device_index}");

    let dev_dir = rustix::io::retry_on_intr(|| {
        openat2(
            CWD,
            "/dev",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
    })
    .map_err(|err| match err {
        Errno::NOSYS => FricoError::new(
            "openat2_unsupported",
            "kernel openat2 confinement is unavailable on this host",
        ),
        _ => FricoError::new(
            "video_dev_dir_unavailable",
            "failed to open /dev directory without symlinks",
        ),
    })?;

    let fd = rustix::io::retry_on_intr(|| {
        openat2(
            dev_dir.as_fd(),
            leaf.as_str(),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
    })
    .map_err(|err| match err {
        Errno::NOSYS => FricoError::new(
            "openat2_unsupported",
            "kernel openat2 confinement is unavailable on this host",
        ),
        Errno::NOENT | Errno::NODEV | Errno::NXIO => FricoError::new(
            "video_device_not_found",
            "requested /dev/video<N> node does not exist or has no bound driver",
        ),
        Errno::ACCESS | Errno::PERM => FricoError::new(
            "video_device_permission_denied",
            "insufficient permissions to open video device read-only",
        ),
        Errno::LOOP | Errno::XDEV => FricoError::new(
            "video_device_symlink_rejected",
            "video device node must not be a symbolic link or cross confinement boundaries",
        ),
        _ => FricoError::new(
            "video_device_open_failed",
            "failed to open video device node read-only",
        ),
    })?;

    let node_info = validate_video_node_fd(fd.as_fd(), device_index)?;
    Ok((fd, node_info))
}

#[allow(unsafe_code)]
fn ioctl_querycap(fd: BorrowedFd<'_>) -> rustix::io::Result<V4l2Capability> {
    rustix::io::retry_on_intr(|| {
        let mut cap = V4l2Capability::zeroed();
        // SAFETY: `fd` was verified by `fstat` as a Linux V4L2 character device
        // (major 81). `VIDIOC_QUERYCAP` is a read-only `_IOR('V', 0, V4l2Capability)`
        // query whose `#[repr(C)]` layout (104 bytes, 4-byte aligned) matches
        // `<linux/videodev2.h>` on x86_64 and aarch64. `cap` is zero-initialized
        // POD valid for all bit patterns.
        unsafe {
            let ctl: Updater<'_, VIDIOC_QUERYCAP, V4l2Capability> = Updater::new(&mut cap);
            ioctl(fd, ctl)?;
        }
        Ok(cap)
    })
}

#[allow(unsafe_code)]
fn ioctl_enum_fmt(
    fd: BorrowedFd<'_>,
    index: u32,
    buf_type: u32,
) -> rustix::io::Result<V4l2FmtDesc> {
    rustix::io::retry_on_intr(|| {
        let mut desc = V4l2FmtDesc::zeroed();
        desc.index = index;
        desc.buf_type = buf_type;
        // SAFETY: `fd` was verified by `fstat` as a Linux V4L2 character device
        // (major 81). `VIDIOC_ENUM_FMT` is a read-only `_IOWR('V', 2, V4l2FmtDesc)`
        // enumeration query whose `#[repr(C)]` layout (64 bytes, 4-byte aligned)
        // matches `<linux/videodev2.h>` on x86_64 and aarch64. `desc` is fully
        // initialized POD valid for all bit patterns.
        unsafe {
            let ctl: Updater<'_, VIDIOC_ENUM_FMT, V4l2FmtDesc> = Updater::new(&mut desc);
            ioctl(fd, ctl)?;
        }
        Ok(desc)
    })
}

#[allow(unsafe_code)]
fn ioctl_enum_framesizes(
    fd: BorrowedFd<'_>,
    index: u32,
    pixel_format: u32,
) -> rustix::io::Result<V4l2FrmSizeEnum> {
    rustix::io::retry_on_intr(|| {
        let mut frm = V4l2FrmSizeEnum::zeroed();
        frm.index = index;
        frm.pixel_format = pixel_format;
        // SAFETY: `fd` was verified by `fstat` as a Linux V4L2 character device
        // (major 81). `VIDIOC_ENUM_FRAMESIZES` is a read-only
        // `_IOWR('V', 74, V4l2FrmSizeEnum)` query whose `#[repr(C)]` layout
        // (44 bytes, 4-byte aligned) matches `<linux/videodev2.h>` on x86_64
        // and aarch64. `frm` is fully initialized POD valid for all bit patterns.
        unsafe {
            let ctl: Updater<'_, VIDIOC_ENUM_FRAMESIZES, V4l2FrmSizeEnum> = Updater::new(&mut frm);
            ioctl(fd, ctl)?;
        }
        Ok(frm)
    })
}

struct LinuxV4l2Transport<'a> {
    fd: BorrowedFd<'a>,
}

impl V4l2Transport for LinuxV4l2Transport<'_> {
    fn querycap(&self) -> Result<V4l2Capability, V4l2Errno> {
        ioctl_querycap(self.fd).map_err(V4l2Errno::from_errno)
    }

    fn enum_fmt(&self, index: u32, buf_type: u32) -> Result<Option<V4l2FmtDesc>, V4l2Errno> {
        match ioctl_enum_fmt(self.fd, index, buf_type) {
            Ok(desc) => Ok(Some(desc)),
            Err(Errno::INVAL) => Ok(None),
            Err(err) => Err(V4l2Errno::from_errno(err)),
        }
    }

    fn enum_framesizes(
        &self,
        index: u32,
        pixel_format: u32,
    ) -> Result<Option<V4l2FrmSizeEnum>, V4l2Errno> {
        match ioctl_enum_framesizes(self.fd, index, pixel_format) {
            Ok(frm) => Ok(Some(frm)),
            Err(Errno::INVAL | Errno::NOTTY | Errno::OPNOTSUPP) => Ok(None),
            Err(err) => Err(V4l2Errno::from_errno(err)),
        }
    }
}

/// Open an explicit `/dev/video<N>` device node read-only and inspect its V4L2 capabilities.
pub(crate) fn inspect_device(device: &Path) -> Result<VideoReport, FricoError> {
    let (fd, node_info) = open_verified_video_device(device)?;
    let transport = LinuxV4l2Transport { fd: fd.as_fd() };
    inspect_video_transport(node_info, &transport)
}

fn classify_driver(raw: &[u8; 16]) -> VideoDriverClass {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let slice = &raw[..end];
    match slice {
        b"qcom-venus" => VideoDriverClass::QcomVenus,
        b"qcom-camss" => VideoDriverClass::QcomCamss,
        _ => VideoDriverClass::OtherRedacted,
    }
}

fn decode_fourcc(pixelformat: u32) -> (String, bool) {
    let big_endian = (pixelformat & 0x8000_0000) != 0;
    let base = pixelformat & 0x7fff_ffff;
    let bytes = base.to_le_bytes();
    let mut s = String::with_capacity(4);
    for b in bytes {
        if (0x20..=0x7e).contains(&b) {
            s.push(char::from(b));
        } else {
            s.push('?');
        }
    }
    (s, big_endian)
}

fn buffer_types_for_caps(caps: u32) -> Vec<V4l2BufferType> {
    let mut types = BTreeSet::new();
    if (caps & (V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_VIDEO_M2M)) != 0 {
        types.insert(V4l2BufferType::VideoCapture);
    }
    if (caps & (V4L2_CAP_VIDEO_OUTPUT | V4L2_CAP_VIDEO_M2M)) != 0 {
        types.insert(V4l2BufferType::VideoOutput);
    }
    if (caps & (V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_VIDEO_M2M_MPLANE)) != 0 {
        types.insert(V4l2BufferType::VideoCaptureMplane);
    }
    if (caps & (V4L2_CAP_VIDEO_OUTPUT_MPLANE | V4L2_CAP_VIDEO_M2M_MPLANE)) != 0 {
        types.insert(V4l2BufferType::VideoOutputMplane);
    }
    if (caps & V4L2_CAP_META_CAPTURE) != 0 {
        types.insert(V4l2BufferType::MetaCapture);
    }
    types.into_iter().collect()
}

fn decode_frame_size(frm: &V4l2FrmSizeEnum) -> Option<VideoFrameSizeSummary> {
    match frm.frmsize_type {
        V4L2_FRMSIZE_TYPE_DISCRETE => Some(VideoFrameSizeSummary::Discrete {
            width: frm.size_data[0],
            height: frm.size_data[1],
        }),
        V4L2_FRMSIZE_TYPE_CONTINUOUS | V4L2_FRMSIZE_TYPE_STEPWISE => {
            Some(VideoFrameSizeSummary::Stepwise {
                min_width: frm.size_data[0],
                max_width: frm.size_data[1],
                step_width: frm.size_data[2],
                min_height: frm.size_data[3],
                max_height: frm.size_data[4],
                step_height: frm.size_data[5],
                continuous: frm.frmsize_type == V4L2_FRMSIZE_TYPE_CONTINUOUS,
            })
        }
        _ => None,
    }
}

/// Inspect a V4L2 device using any read-only [`V4l2Transport`] implementation.
pub fn inspect_video_transport<T: V4l2Transport>(
    node: VideoDeviceNodeInfo,
    transport: &T,
) -> Result<VideoReport, FricoError> {
    if node.major != VIDEO_MAJOR {
        return Err(FricoError::new(
            "video_device_wrong_major",
            "character device major number does not match Linux V4L2 (81)",
        ));
    }

    let cap = transport.querycap().map_err(|err| match err {
        V4l2Errno::NotTty | V4l2Errno::Inval => FricoError::new(
            "video_querycap_unsupported",
            "device does not support V4L2 VIDIOC_QUERYCAP",
        ),
        V4l2Errno::Permission => FricoError::new(
            "video_querycap_permission_denied",
            "insufficient permissions for V4L2 VIDIOC_QUERYCAP",
        ),
        V4l2Errno::NoDev => FricoError::new(
            "video_device_unbound",
            "video device is no longer present during VIDIOC_QUERYCAP",
        ),
        _ => FricoError::new(
            "video_querycap_failed",
            "read-only V4L2 VIDIOC_QUERYCAP failed",
        ),
    })?;

    let has_device_caps_flag = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) != 0;
    let effective_caps_raw = if has_device_caps_flag {
        cap.device_caps
    } else {
        cap.capabilities
    };
    let kernel_version = [
        ((cap.version >> 16) & 0xff) as u8,
        ((cap.version >> 8) & 0xff) as u8,
        (cap.version & 0xff) as u8,
    ];
    let driver_class = classify_driver(&cap.driver);

    let capability_flags = VideoCapabilityFlags {
        video_capture: (effective_caps_raw & V4L2_CAP_VIDEO_CAPTURE) != 0,
        video_output: (effective_caps_raw & V4L2_CAP_VIDEO_OUTPUT) != 0,
        video_capture_mplane: (effective_caps_raw & V4L2_CAP_VIDEO_CAPTURE_MPLANE) != 0,
        video_output_mplane: (effective_caps_raw & V4L2_CAP_VIDEO_OUTPUT_MPLANE) != 0,
        video_m2m: (effective_caps_raw & V4L2_CAP_VIDEO_M2M) != 0,
        video_m2m_mplane: (effective_caps_raw & V4L2_CAP_VIDEO_M2M_MPLANE) != 0,
        meta_capture: (effective_caps_raw & V4L2_CAP_META_CAPTURE) != 0,
        streaming: (effective_caps_raw & V4L2_CAP_STREAMING) != 0,
        io_mc: (effective_caps_raw & V4L2_CAP_IO_MC) != 0,
    };

    let mut blockers = Vec::new();
    let mut warnings = vec![
        HardwareIssue::new(
            "driver_name_not_headset_identity",
            "Qualcomm V4L2 driver names (qcom-venus, qcom-camss) are shared across many SM8250 devices and do not establish PICO 4 headset identity.",
        ),
        HardwareIssue::new(
            "read_only_capability_probe",
            "Read-only V4L2 capability/format queries do not prove firmware loading, physical sensor identity, media-controller routing, or live frame capture.",
        ),
    ];

    let mut formats = Vec::new();
    let mut formats_truncated = false;
    let mut enum_fmt_had_error = false;
    for buf_type in buffer_types_for_caps(effective_caps_raw) {
        let mut hit_end = false;
        for index in 0..MAX_ENUM_FORMATS {
            match transport.enum_fmt(index, buf_type.as_u32()) {
                Ok(Some(desc)) => {
                    let (pixelformat_fourcc, big_endian) = decode_fourcc(desc.pixelformat);
                    formats.push(VideoFormatSummary {
                        buf_type,
                        pixelformat_raw: desc.pixelformat,
                        pixelformat_fourcc,
                        big_endian,
                        compressed: (desc.flags & V4L2_FMT_FLAG_COMPRESSED) != 0,
                        emulated: (desc.flags & V4L2_FMT_FLAG_EMULATED) != 0,
                        continuous_bytestream: (desc.flags & V4L2_FMT_FLAG_CONTINUOUS_BYTESTREAM)
                            != 0,
                        dyn_resolution: (desc.flags & V4L2_FMT_FLAG_DYN_RESOLUTION) != 0,
                        mbus_code: desc.mbus_code,
                        frame_sizes: Vec::new(),
                    });
                }
                Ok(None) => {
                    hit_end = true;
                    break;
                }
                Err(_) => {
                    enum_fmt_had_error = true;
                    hit_end = true;
                    break;
                }
            }
        }
        if !hit_end {
            match transport.enum_fmt(MAX_ENUM_FORMATS, buf_type.as_u32()) {
                Ok(Some(_)) => formats_truncated = true,
                Ok(None) => {}
                Err(_) => enum_fmt_had_error = true,
            }
        }
    }

    if enum_fmt_had_error {
        warnings.push(HardwareIssue::new(
            "video_enum_fmt_partial",
            "Driver rejected VIDIOC_ENUM_FMT on at least one advertised buffer queue.",
        ));
    }
    if formats_truncated {
        warnings.push(HardwareIssue::new(
            "video_enum_fmt_truncated",
            "VIDIOC_ENUM_FMT reached the bounded per-queue limit; remaining formats were not queried.",
        ));
    }

    // Bounded VIDIOC_ENUM_FRAMESIZES per unique pixelformat (at most MAX_FRAMESIZE_FORMATS).
    let mut framesizes_by_fmt: BTreeMap<u32, Vec<VideoFrameSizeSummary>> = BTreeMap::new();
    let mut framesizes_truncated = false;
    let mut framesize_had_error = false;
    for fmt in &formats {
        if framesizes_by_fmt.contains_key(&fmt.pixelformat_raw) {
            continue;
        }
        if framesizes_by_fmt.len() >= MAX_FRAMESIZE_FORMATS {
            framesizes_truncated = true;
            continue;
        }
        let mut sizes = Vec::new();
        let mut hit_end = false;
        for index in 0..MAX_ENUM_FRAMESIZES {
            match transport.enum_framesizes(index, fmt.pixelformat_raw) {
                Ok(Some(frm)) => {
                    if let Some(decoded) = decode_frame_size(&frm) {
                        let is_range = matches!(decoded, VideoFrameSizeSummary::Stepwise { .. });
                        sizes.push(decoded);
                        if is_range {
                            hit_end = true;
                            break;
                        }
                    } else {
                        hit_end = true;
                        break;
                    }
                }
                Ok(None) => {
                    hit_end = true;
                    break;
                }
                Err(_) => {
                    framesize_had_error = true;
                    hit_end = true;
                    break;
                }
            }
        }
        if !hit_end {
            match transport.enum_framesizes(MAX_ENUM_FRAMESIZES, fmt.pixelformat_raw) {
                Ok(Some(_)) => framesizes_truncated = true,
                Ok(None) => {}
                Err(_) => framesize_had_error = true,
            }
        }
        framesizes_by_fmt.insert(fmt.pixelformat_raw, sizes);
    }

    for fmt in &mut formats {
        if let Some(sizes) = framesizes_by_fmt.get(&fmt.pixelformat_raw) {
            fmt.frame_sizes = sizes.clone();
        }
    }
    if framesize_had_error {
        warnings.push(HardwareIssue::new(
            "video_enum_framesizes_partial",
            "Driver returned an unexpected transport error during VIDIOC_ENUM_FRAMESIZES.",
        ));
    }
    if framesizes_truncated {
        warnings.push(HardwareIssue::new(
            "video_enum_framesizes_truncated",
            "VIDIOC_ENUM_FRAMESIZES reached bounded format or entry limits.",
        ));
    }

    let query_complete =
        !enum_fmt_had_error && !framesize_had_error && !formats_truncated && !framesizes_truncated;
    if !query_complete {
        blockers.push(HardwareIssue::new(
            "video_capability_query_incomplete",
            "Read-only format or frame-size enumeration was incomplete or truncated; capabilities cannot pass.",
        ));
    }

    let has_capture_format = formats.iter().any(|f| {
        matches!(
            f.buf_type,
            V4l2BufferType::VideoCapture | V4l2BufferType::VideoCaptureMplane
        )
    });
    let has_output_format = formats.iter().any(|f| {
        matches!(
            f.buf_type,
            V4l2BufferType::VideoOutput | V4l2BufferType::VideoOutputMplane
        )
    });

    let venus_m2m_capabilities_present = driver_class == VideoDriverClass::QcomVenus
        && (capability_flags.video_m2m_mplane || capability_flags.video_m2m)
        && capability_flags.streaming
        && has_capture_format
        && has_output_format
        && query_complete;

    let tracking_format_and_dimensions_compatible = driver_class == VideoDriverClass::QcomCamss
        && (capability_flags.video_capture_mplane || capability_flags.video_capture)
        && capability_flags.streaming
        && formats.iter().any(|fmt| {
            let is_mono = matches!(fmt.pixelformat_raw, FOURCC_Y10P | FOURCC_Y10 | FOURCC_GREY);
            is_mono
                && fmt
                    .frame_sizes
                    .iter()
                    .any(|sz| sz.contains_dimensions(PICO4_OV7251_WIDTH, PICO4_OV7251_HEIGHT))
        });

    let (driver_role, status) = match driver_class {
        VideoDriverClass::QcomVenus => {
            let caps_ok = (capability_flags.video_m2m_mplane || capability_flags.video_m2m)
                && capability_flags.streaming
                && has_capture_format
                && has_output_format;
            if !caps_ok {
                blockers.push(HardwareIssue::new(
                    "venus_capabilities_incomplete",
                    "qcom-venus device did not report expected M2M streaming capabilities and both capture/output formats.",
                ));
            }
            let verdict = if venus_m2m_capabilities_present {
                VideoInspectStatus::RecognizedDriverCapabilities
            } else {
                VideoInspectStatus::InconclusiveDriverCapabilities
            };
            (VideoDriverRole::QualcommVenusCodec, verdict)
        }
        VideoDriverClass::QcomCamss => {
            let has_capture =
                capability_flags.video_capture_mplane || capability_flags.video_capture;
            let base_ok = has_capture && capability_flags.streaming && !formats.is_empty();
            if !base_ok {
                blockers.push(HardwareIssue::new(
                    "camss_capabilities_incomplete",
                    "qcom-camss device did not report expected capture streaming capabilities and formats.",
                ));
            } else if !tracking_format_and_dimensions_compatible {
                warnings.push(HardwareIssue::new(
                    "camss_tracking_mode_unconfirmed",
                    "qcom-camss node did not advertise monochrome tracking format (Y10P/Y10/GREY) with a 640x481-compatible frame-size envelope (may be a PIX/YUV node or unconfigured pipeline).",
                ));
                blockers.push(HardwareIssue::new(
                    "camss_tracking_envelope_unconfirmed",
                    "qcom-camss capture node lacks confirmed monochrome tracking format and 640x481-compatible frame-size envelope.",
                ));
            } else {
                warnings.push(HardwareIssue::new(
                    "camss_sensor_identity_unverified",
                    "Matching qcom-camss monochrome format and 640x481-compatible DMA dimension range does not identify an OV7251 sensor or PICO 4 headset (media-controller subdevs not queried).",
                ));
            }
            let verdict = if base_ok && tracking_format_and_dimensions_compatible && query_complete
            {
                VideoInspectStatus::RecognizedDriverCapabilities
            } else {
                VideoInspectStatus::InconclusiveDriverCapabilities
            };
            (VideoDriverRole::QualcommCamssCapture, verdict)
        }
        VideoDriverClass::OtherRedacted => {
            blockers.push(HardwareIssue::new(
                "unrelated_or_unsupported_video_driver",
                "V4L2 driver is not a recognized Qualcomm Venus or CAMSS driver.",
            ));
            (
                VideoDriverRole::UnrelatedOrUnsupported,
                VideoInspectStatus::UnrelatedOrUnsupportedDriver,
            )
        }
    };

    Ok(VideoReport {
        schema_version: VIDEO_REPORT_SCHEMA_VERSION,
        status,
        device_index: node.device_index,
        major: node.major,
        minor: node.minor,
        driver_class,
        driver_role,
        kernel_version,
        capabilities_raw: cap.capabilities,
        device_caps_raw: cap.device_caps,
        effective_caps_raw,
        has_device_caps_flag,
        capability_flags,
        formats,
        query_complete,
        formats_truncated,
        framesizes_truncated,
        venus_m2m_capabilities_present,
        tracking_format_and_dimensions_compatible,
        headset_identity_proven: false,
        sensor_identity_proven: false,
        read_only_query_only: true,
        hardware_mutated: false,
        streaming_started: false,
        installation_allowed: false,
        blockers,
        warnings,
    })
}

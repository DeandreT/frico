// SPDX-License-Identifier: MIT
//! Confined Linux device access and the three read-only V4L2 ioctls.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, fstat, major, minor, openat2};
use rustix::io::Errno;
use rustix::ioctl::{Updater, ioctl};

use crate::common::FricoError;

use super::{
    MAX_VIDEO_DEVICE_INDEX, V4l2Capability, V4l2Errno, V4l2FmtDesc, V4l2FrmSizeEnum, V4l2Transport,
    VIDEO_MAJOR, VIDIOC_ENUM_FMT, VIDIOC_ENUM_FRAMESIZES, VIDIOC_QUERYCAP, VideoDeviceNodeInfo,
    VideoReport, inspect_video_transport,
};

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

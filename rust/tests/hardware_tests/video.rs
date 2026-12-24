// SPDX-License-Identifier: MIT
//! V4L2 UAPI, confined node validation, and synthetic transport checks.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use device_tools::common::TextRender;
use device_tools::hardware::video::{
    FOURCC_Y10P, MAX_ENUM_FORMATS, V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
    V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, V4L2_CAP_DEVICE_CAPS, V4L2_CAP_IO_MC, V4L2_CAP_STREAMING,
    V4L2_CAP_VIDEO_CAPTURE, V4L2_CAP_VIDEO_CAPTURE_MPLANE, V4L2_CAP_VIDEO_M2M_MPLANE,
    V4L2_FMT_FLAG_COMPRESSED, V4L2_FMT_FLAG_DYN_RESOLUTION, V4L2_FRMSIZE_TYPE_CONTINUOUS,
    V4L2_FRMSIZE_TYPE_DISCRETE, V4L2_FRMSIZE_TYPE_STEPWISE, V4l2Capability, V4l2Errno, V4l2FmtDesc,
    V4l2FrmSizeEnum, V4l2Transport, VIDEO_MAJOR, VideoDeviceNodeInfo, inspect_video_transport,
    parse_video_device_path, v4l2_fourcc, validate_video_node_fd,
};
use device_tools::hardware::{
    V4l2BufferType, VideoArgs, VideoDriverClass, VideoDriverRole, VideoFrameSizeSummary,
    VideoInspectStatus, video,
};

use super::{TempDir, write_file};

fn copy_c_bytes<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut buf = [0_u8; N];
    let len = text.len().min(N.saturating_sub(1));
    buf[..len].copy_from_slice(&text[..len]);
    buf
}

struct MockV4l2Transport {
    cap: Result<V4l2Capability, V4l2Errno>,
    formats: BTreeMap<u32, Vec<V4l2FmtDesc>>,
    framesizes: BTreeMap<u32, Vec<V4l2FrmSizeEnum>>,
    enum_fmt_errors: BTreeMap<u32, V4l2Errno>,
    framesize_errors: BTreeMap<u32, V4l2Errno>,
}

impl V4l2Transport for MockV4l2Transport {
    fn querycap(&self) -> Result<V4l2Capability, V4l2Errno> {
        self.cap
    }

    fn enum_fmt(&self, index: u32, buf_type: u32) -> Result<Option<V4l2FmtDesc>, V4l2Errno> {
        if let Some(&err) = self.enum_fmt_errors.get(&buf_type) {
            return Err(err);
        }
        let Some(list) = self.formats.get(&buf_type) else {
            return Ok(None);
        };
        Ok(list.get(index as usize).copied())
    }

    fn enum_framesizes(
        &self,
        index: u32,
        pixel_format: u32,
    ) -> Result<Option<V4l2FrmSizeEnum>, V4l2Errno> {
        if let Some(&err) = self.framesize_errors.get(&pixel_format) {
            return Err(err);
        }
        let Some(list) = self.framesizes.get(&pixel_format) else {
            return Ok(None);
        };
        Ok(list.get(index as usize).copied())
    }
}

#[test]
fn video_uapi_abi_layout_and_opcodes_match_linux_x86_64_and_aarch64() {
    assert_eq!(VIDEO_MAJOR, 81);
    assert_eq!(std::mem::size_of::<V4l2Capability>(), 104);
    assert_eq!(std::mem::align_of::<V4l2Capability>(), 4);
    assert_eq!(std::mem::size_of::<V4l2FmtDesc>(), 64);
    assert_eq!(std::mem::align_of::<V4l2FmtDesc>(), 4);
    assert_eq!(std::mem::size_of::<V4l2FrmSizeEnum>(), 44);
    assert_eq!(std::mem::align_of::<V4l2FrmSizeEnum>(), 4);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        not(target_env = "musl")
    ))]
    {
        use device_tools::hardware::video::{
            VIDIOC_ENUM_FMT, VIDIOC_ENUM_FRAMESIZES, VIDIOC_QUERYCAP,
        };

        assert_eq!(VIDIOC_QUERYCAP, 0x8068_5600);
        assert_eq!(VIDIOC_ENUM_FMT, 0xC040_5602);
        assert_eq!(VIDIOC_ENUM_FRAMESIZES, 0xC02C_564A);
    }
    assert_eq!(
        v4l2_fourcc(b'N', b'V', b'1', b'2'),
        u32::from_le_bytes(*b"NV12")
    );
    assert_eq!(FOURCC_Y10P, u32::from_le_bytes(*b"Y10P"));
}

#[test]
fn video_path_validation_and_char_device_gate_without_touching_hardware() {
    assert_eq!(
        parse_video_device_path(Path::new("/dev/video0")).expect("video0"),
        0
    );
    assert_eq!(
        parse_video_device_path(Path::new("/dev/video32")).expect("video32"),
        32
    );
    assert_eq!(
        parse_video_device_path(Path::new("/dev/video255")).expect("video255"),
        255
    );

    for bad in [
        "",
        "video0",
        "/dev/video",
        "/dev/null",
        "/dev/video00",
        "/dev/video01",
        "/dev/video256",
        "/dev/video-1",
        "/dev/video0/",
        "/dev/video0/../null",
        "//dev/video0",
        "/tmp/PRIVACY_DEV_PATH_44444/video0",
    ] {
        let err = parse_video_device_path(Path::new(bad)).expect_err("must reject invalid path");
        assert_eq!(err.code(), "invalid_video_device_path");
        assert!(!err.to_string().contains("PRIVACY_DEV_PATH_44444"));
    }

    // Top-level `video()` rejects non-`/dev/videoN` paths before any filesystem call.
    let err_cli = video(&VideoArgs {
        device: PathBuf::from("/tmp/PRIVACY_DEV_PATH_44444/video0"),
    })
    .expect_err("must reject non-/dev/videoN");
    assert_eq!(err_cli.code(), "invalid_video_device_path");
    assert!(!err_cli.to_string().contains("PRIVACY_DEV_PATH_44444"));

    // Live fstat check rejects a regular file FD before any ioctl can be issued.
    let tmp = TempDir::new().expect("create tempdir");
    let regular_path = tmp.path().join("fake_video0");
    write_file(&regular_path, b"not a char device");
    let fh = fs::File::open(&regular_path).expect("open regular file");
    let stat_err = validate_video_node_fd(fh.as_fd(), 0)
        .expect_err("regular file must fail character device check");
    assert_eq!(stat_err.code(), "video_device_not_char_node");

    // Wrong character device major (e.g. major 1 != 81) rejected before querycap.
    let mock = MockV4l2Transport {
        cap: Ok(V4l2Capability::zeroed()),
        formats: BTreeMap::new(),
        framesizes: BTreeMap::new(),
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let major_err = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 0,
            major: 1,
            minor: 3,
        },
        &mock,
    )
    .expect_err("wrong major must fail closed");
    assert_eq!(major_err.code(), "video_device_wrong_major");
}

#[test]
fn video_mock_transport_qcom_venus_m2m_codec() {
    let mut cap = V4l2Capability::zeroed();
    cap.driver = copy_c_bytes(b"qcom-venus");
    cap.card = copy_c_bytes(b"Qualcomm Venus video decoder");
    cap.bus_info = copy_c_bytes(b"plat:aa00000.video-codec:dec");
    cap.version = (7 << 16) | (2 << 8);
    cap.capabilities = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS;
    cap.device_caps = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING;

    let mut fmt_out = V4l2FmtDesc::zeroed();
    fmt_out.index = 0;
    fmt_out.buf_type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    fmt_out.flags = V4L2_FMT_FLAG_COMPRESSED | V4L2_FMT_FLAG_DYN_RESOLUTION;
    fmt_out.description = copy_c_bytes(b"H.264");
    fmt_out.pixelformat = v4l2_fourcc(b'H', b'2', b'6', b'4');

    let mut fmt_cap = V4l2FmtDesc::zeroed();
    fmt_cap.index = 0;
    fmt_cap.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_cap.description = copy_c_bytes(b"Y/UV 4:2:0");
    fmt_cap.pixelformat = v4l2_fourcc(b'N', b'V', b'1', b'2');

    let mut frm_step = V4l2FrmSizeEnum::zeroed();
    frm_step.index = 0;
    frm_step.pixel_format = fmt_out.pixelformat;
    frm_step.frmsize_type = V4L2_FRMSIZE_TYPE_STEPWISE;
    frm_step.size_data = [64, 4096, 16, 64, 2160, 16];

    let mut formats = BTreeMap::new();
    formats.insert(V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, vec![fmt_out]);
    formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_cap]);
    let mut framesizes = BTreeMap::new();
    framesizes.insert(fmt_out.pixelformat, vec![frm_step]);

    let transport = MockV4l2Transport {
        cap: Ok(cap),
        formats,
        framesizes,
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 32,
            major: VIDEO_MAJOR,
            minor: 32,
        },
        &transport,
    )
    .expect("venus query should succeed");

    assert_eq!(
        report.status,
        VideoInspectStatus::RecognizedDriverCapabilities
    );
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.driver_class, VideoDriverClass::QcomVenus);
    assert_eq!(report.driver_role, VideoDriverRole::QualcommVenusCodec);
    assert_eq!(report.kernel_version, [7, 2, 0]);
    assert!(report.query_complete);
    assert!(report.venus_m2m_capabilities_present);
    assert!(!report.tracking_format_and_dimensions_compatible);
    assert!(!report.headset_identity_proven);
    assert!(!report.sensor_identity_proven);
    assert!(report.read_only_query_only);
    assert!(!report.hardware_mutated);
    assert!(!report.streaming_started);
    assert!(!report.installation_allowed);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "driver_name_not_headset_identity")
    );
    assert_eq!(report.formats.len(), 2);
    assert!(report.formats.iter().any(|f| {
        f.buf_type == V4l2BufferType::VideoOutputMplane
            && f.pixelformat_fourcc == "H264"
            && f.compressed
            && matches!(
                f.frame_sizes.first(),
                Some(VideoFrameSizeSummary::Stepwise {
                    max_width: 4096,
                    max_height: 2160,
                    ..
                })
            )
    }));
}

#[test]
fn video_mock_transport_qcom_camss_tracking_envelope_not_sensor_proof() {
    // Matches pinned camss-video.c: driver="qcom-camss", V4L2_CAP_IO_MC,
    // and V4L2_FRMSIZE_TYPE_CONTINUOUS 1..=8191 x 1..=8191.
    let mut cap = V4l2Capability::zeroed();
    cap.driver = copy_c_bytes(b"qcom-camss");
    cap.card = copy_c_bytes(b"Qualcomm Camera Subsystem");
    cap.bus_info = copy_c_bytes(b"platform:acb3000.camss");
    cap.version = (7 << 16) | (2 << 8);
    cap.capabilities =
        V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC | V4L2_CAP_DEVICE_CAPS;
    cap.device_caps = V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC;

    let mut fmt_y10p = V4l2FmtDesc::zeroed();
    fmt_y10p.index = 0;
    fmt_y10p.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_y10p.description = copy_c_bytes(b"10-bit Greyscale (MIPI Packed)");
    fmt_y10p.pixelformat = FOURCC_Y10P;

    let mut frm_cont = V4l2FrmSizeEnum::zeroed();
    frm_cont.index = 0;
    frm_cont.pixel_format = FOURCC_Y10P;
    frm_cont.frmsize_type = V4L2_FRMSIZE_TYPE_CONTINUOUS;
    frm_cont.size_data = [1, 8191, 1, 1, 8191, 1];

    let mut formats = BTreeMap::new();
    formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_y10p]);
    let mut framesizes = BTreeMap::new();
    framesizes.insert(FOURCC_Y10P, vec![frm_cont]);

    let transport = MockV4l2Transport {
        cap: Ok(cap),
        formats,
        framesizes,
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 0,
            major: VIDEO_MAJOR,
            minor: 0,
        },
        &transport,
    )
    .expect("camss query should succeed");

    assert_eq!(
        report.status,
        VideoInspectStatus::RecognizedDriverCapabilities
    );
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.driver_class, VideoDriverClass::QcomCamss);
    assert_eq!(report.driver_role, VideoDriverRole::QualcommCamssCapture);
    assert!(report.query_complete);
    assert!(report.tracking_format_and_dimensions_compatible);
    assert!(!report.venus_m2m_capabilities_present);
    assert!(!report.headset_identity_proven);
    assert!(!report.sensor_identity_proven);
    assert!(report.capability_flags.io_mc);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "camss_sensor_identity_unverified")
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "driver_name_not_headset_identity")
    );
    assert_eq!(report.formats.len(), 1);
    assert_eq!(report.formats[0].pixelformat_fourcc, "Y10P");
    let rendered = report.render_text();
    assert!(rendered.contains("recognized_driver_capabilities"));
    assert!(rendered.contains("headset_identity_proven=false"));
    assert!(rendered.contains("sensor_identity_proven=false"));
}

#[test]
fn video_mock_transport_inconclusive_controls_never_pass() {
    // 1. Arbitrary qcom-camss PIX/YUV streaming node without monochrome tracking format -> exit 2.
    let mut camss_cap = V4l2Capability::zeroed();
    camss_cap.driver = copy_c_bytes(b"qcom-camss");
    camss_cap.version = (7 << 16) | (2 << 8);
    camss_cap.capabilities =
        V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC | V4L2_CAP_DEVICE_CAPS;
    camss_cap.device_caps = V4L2_CAP_VIDEO_CAPTURE_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC;

    let mut fmt_nv12 = V4l2FmtDesc::zeroed();
    fmt_nv12.index = 0;
    fmt_nv12.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_nv12.pixelformat = v4l2_fourcc(b'N', b'V', b'1', b'2');

    let mut frm_pix = V4l2FrmSizeEnum::zeroed();
    frm_pix.index = 0;
    frm_pix.pixel_format = fmt_nv12.pixelformat;
    frm_pix.frmsize_type = V4L2_FRMSIZE_TYPE_CONTINUOUS;
    frm_pix.size_data = [1, 8191, 1, 1, 4096, 1];

    let mut nv12_formats = BTreeMap::new();
    nv12_formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_nv12]);
    let mut nv12_framesizes = BTreeMap::new();
    nv12_framesizes.insert(fmt_nv12.pixelformat, vec![frm_pix]);

    let nv12_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 4,
            major: VIDEO_MAJOR,
            minor: 4,
        },
        &MockV4l2Transport {
            cap: Ok(camss_cap),
            formats: nv12_formats,
            framesizes: nv12_framesizes,
            enum_fmt_errors: BTreeMap::new(),
            framesize_errors: BTreeMap::new(),
        },
    )
    .expect("arbitrary camss node returns inconclusive report");
    assert_eq!(
        nv12_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(nv12_report.exit_code(), 2);
    assert!(!nv12_report.tracking_format_and_dimensions_compatible);
    assert!(!nv12_report.headset_identity_proven);
    assert!(
        nv12_report
            .warnings
            .iter()
            .any(|w| w.code == "camss_tracking_mode_unconfirmed")
    );
    assert!(
        nv12_report
            .blockers
            .iter()
            .any(|b| b.code == "camss_tracking_envelope_unconfirmed")
    );

    // 2. qcom-camss Y10P node with incompatible discrete dimensions (1920x1080 only) -> exit 2.
    let mut fmt_y10p = V4l2FmtDesc::zeroed();
    fmt_y10p.index = 0;
    fmt_y10p.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_y10p.pixelformat = FOURCC_Y10P;

    let mut frm_1080p = V4l2FrmSizeEnum::zeroed();
    frm_1080p.index = 0;
    frm_1080p.pixel_format = FOURCC_Y10P;
    frm_1080p.frmsize_type = V4L2_FRMSIZE_TYPE_DISCRETE;
    frm_1080p.size_data = [1920, 1080, 0, 0, 0, 0];

    let mut y10p_formats = BTreeMap::new();
    y10p_formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, vec![fmt_y10p]);
    let mut y10p_bad_sizes = BTreeMap::new();
    y10p_bad_sizes.insert(FOURCC_Y10P, vec![frm_1080p]);

    let wrong_dim_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 5,
            major: VIDEO_MAJOR,
            minor: 5,
        },
        &MockV4l2Transport {
            cap: Ok(camss_cap),
            formats: y10p_formats,
            framesizes: y10p_bad_sizes,
            enum_fmt_errors: BTreeMap::new(),
            framesize_errors: BTreeMap::new(),
        },
    )
    .expect("wrong dimensions returns inconclusive report");
    assert_eq!(
        wrong_dim_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(wrong_dim_report.exit_code(), 2);
    assert!(!wrong_dim_report.tracking_format_and_dimensions_compatible);

    // 3. Incomplete VIDIOC_ENUM_FRAMESIZES (EIO) must NEVER pass even when Y10P matched.
    let mut fmt_second = V4l2FmtDesc::zeroed();
    fmt_second.index = 1;
    fmt_second.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
    fmt_second.pixelformat = v4l2_fourcc(b'N', b'V', b'1', b'2');

    let mut frm_cont = V4l2FrmSizeEnum::zeroed();
    frm_cont.index = 0;
    frm_cont.pixel_format = FOURCC_Y10P;
    frm_cont.frmsize_type = V4L2_FRMSIZE_TYPE_CONTINUOUS;
    frm_cont.size_data = [1, 8191, 1, 1, 8191, 1];

    let mut two_formats = BTreeMap::new();
    two_formats.insert(
        V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        vec![fmt_y10p, fmt_second],
    );
    let mut ok_y10p_sizes = BTreeMap::new();
    ok_y10p_sizes.insert(FOURCC_Y10P, vec![frm_cont]);
    let mut framesize_errors = BTreeMap::new();
    framesize_errors.insert(fmt_second.pixelformat, V4l2Errno::Io);

    let incomplete_fs_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 6,
            major: VIDEO_MAJOR,
            minor: 6,
        },
        &MockV4l2Transport {
            cap: Ok(camss_cap),
            formats: two_formats,
            framesizes: ok_y10p_sizes,
            enum_fmt_errors: BTreeMap::new(),
            framesize_errors,
        },
    )
    .expect("incomplete framesize query returns inconclusive report");
    assert_eq!(
        incomplete_fs_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(incomplete_fs_report.exit_code(), 2);
    assert!(!incomplete_fs_report.query_complete);
    assert!(
        incomplete_fs_report
            .blockers
            .iter()
            .any(|b| b.code == "video_capability_query_incomplete")
    );

    // 4. Incomplete qcom-venus query (ENUM_FMT error on capture queue) must NEVER pass.
    let mut venus_cap = V4l2Capability::zeroed();
    venus_cap.driver = copy_c_bytes(b"qcom-venus");
    venus_cap.version = (7 << 16) | (2 << 8);
    venus_cap.capabilities = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS;
    venus_cap.device_caps = V4L2_CAP_VIDEO_M2M_MPLANE | V4L2_CAP_STREAMING;

    let mut fmt_out = V4l2FmtDesc::zeroed();
    fmt_out.index = 0;
    fmt_out.buf_type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
    fmt_out.flags = V4L2_FMT_FLAG_COMPRESSED;
    fmt_out.pixelformat = v4l2_fourcc(b'H', b'2', b'6', b'4');

    let mut venus_formats = BTreeMap::new();
    venus_formats.insert(V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, vec![fmt_out]);
    let mut enum_fmt_errors = BTreeMap::new();
    enum_fmt_errors.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4l2Errno::Io);

    let incomplete_venus_report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 33,
            major: VIDEO_MAJOR,
            minor: 33,
        },
        &MockV4l2Transport {
            cap: Ok(venus_cap),
            formats: venus_formats,
            framesizes: BTreeMap::new(),
            enum_fmt_errors,
            framesize_errors: BTreeMap::new(),
        },
    )
    .expect("incomplete venus query returns inconclusive report");
    assert_eq!(
        incomplete_venus_report.status,
        VideoInspectStatus::InconclusiveDriverCapabilities
    );
    assert_eq!(incomplete_venus_report.exit_code(), 2);
    assert!(!incomplete_venus_report.query_complete);
    assert!(!incomplete_venus_report.venus_m2m_capabilities_present);
    assert!(
        incomplete_venus_report
            .blockers
            .iter()
            .any(|b| b.code == "video_capability_query_incomplete")
    );
}

#[test]
fn video_mock_transport_unrelated_driver_privacy_redaction_and_truncation() {
    let mut cap = V4l2Capability::zeroed();
    cap.driver = copy_c_bytes(b"PRIVACY_DRV_777");
    cap.card = copy_c_bytes(b"PRIVACY_CARD_888");
    cap.bus_info = copy_c_bytes(b"usb-PRIVACY_BUS_999");
    cap.version = (6 << 16) | (12 << 8);
    cap.capabilities = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS;
    cap.device_caps = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;

    // Provide MAX_ENUM_FORMATS + 2 entries to verify bounded truncation.
    let mut many_formats = Vec::new();
    for i in 0..(MAX_ENUM_FORMATS + 2) {
        let mut f = V4l2FmtDesc::zeroed();
        f.index = i;
        f.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        f.description = copy_c_bytes(b"PRIVACY_DESC_666");
        f.pixelformat = v4l2_fourcc(b'Y', b'U', b'Y', b'V');
        many_formats.push(f);
    }

    let mut formats = BTreeMap::new();
    formats.insert(V4L2_BUF_TYPE_VIDEO_CAPTURE, many_formats);

    let transport = MockV4l2Transport {
        cap: Ok(cap),
        formats,
        framesizes: BTreeMap::new(),
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let report = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 2,
            major: VIDEO_MAJOR,
            minor: 2,
        },
        &transport,
    )
    .expect("unrelated driver query returns unsupported report");

    assert_eq!(
        report.status,
        VideoInspectStatus::UnrelatedOrUnsupportedDriver
    );
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.driver_class, VideoDriverClass::OtherRedacted);
    assert_eq!(report.driver_role, VideoDriverRole::UnrelatedOrUnsupported);
    assert!(!report.query_complete);
    assert!(report.formats_truncated);
    assert!(!report.headset_identity_proven);
    assert!(!report.sensor_identity_proven);
    assert_eq!(report.formats.len(), MAX_ENUM_FORMATS as usize);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "video_enum_fmt_truncated")
    );

    let json = serde_json::to_string(&report).expect("serialize video report");
    let text = report.render_text();
    for sentinel in [
        "PRIVACY_DRV_777",
        "PRIVACY_CARD_888",
        "PRIVACY_BUS_999",
        "PRIVACY_DESC_666",
    ] {
        assert!(!json.contains(sentinel), "video JSON leaked sentinel");
        assert!(!text.contains(sentinel), "video text leaked sentinel");
    }

    // ENOTTY on VIDIOC_QUERYCAP fails cleanly with sanitized FricoError.
    let bad_transport = MockV4l2Transport {
        cap: Err(V4l2Errno::NotTty),
        formats: BTreeMap::new(),
        framesizes: BTreeMap::new(),
        enum_fmt_errors: BTreeMap::new(),
        framesize_errors: BTreeMap::new(),
    };
    let err = inspect_video_transport(
        VideoDeviceNodeInfo {
            device_index: 3,
            major: VIDEO_MAJOR,
            minor: 3,
        },
        &bad_transport,
    )
    .expect_err("ENOTTY querycap must fail");
    assert_eq!(err.code(), "video_querycap_unsupported");
}

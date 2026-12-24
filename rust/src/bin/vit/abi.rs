// SPDX-License-Identifier: MIT
//! Only the VIT 2.0.1 declarations used by this diagnostic.

use std::ffi::{c_char, c_void};

pub const VERSION: [u32; 3] = [2, 0, 1];
pub const L8: u32 = 1;
pub const CAMERA_CALIBRATION: u32 = 0;
pub const IMU_CALIBRATION: u32 = 1;
pub const NO_DISTORTION: u32 = 0;
pub const REPORT_NOFOLLOW: i32 = 0o100000;

macro_rules! layouts {
    ($(
        $name:ident ($c_type:literal) { $($field:ident : $ty:ty),+ $(,)? }
    )+) => {
        $(
            #[repr(C)]
            pub struct $name { $(pub $field: $ty),+ }
        )+

        #[cfg(target_arch = "x86_64")]
        fn layout_checks(source: &mut String) {
            use std::fmt::Write;
            $(
                let _ = writeln!(source, "_Static_assert(sizeof({}) == {}, \"{} size\");",
                    $c_type, size_of::<$name>(), stringify!($name));
                let _ = writeln!(source, "_Static_assert(_Alignof({}) == {}, \"{} alignment\");",
                    $c_type, align_of::<$name>(), stringify!($name));
                $(
                    let _ = writeln!(source, "_Static_assert(offsetof({}, {}) == {}, \"{} offset\");",
                        $c_type, stringify!($field), std::mem::offset_of!($name, $field), stringify!($field));
                )+
            )+
        }
    }
}

layouts! {
    Config("vit_config_t") {
        file: *const c_char, cam_count: u32, imu_count: u32, show_ui: bool,
    }
    Extensions("vit_tracker_extension_set_t") {
        has_add_camera_calibration: bool, has_add_imu_calibration: bool,
        has_pose_timing: bool, has_pose_features: bool,
    }
    Imu("vit_imu_sample_t") {
        timestamp: i64, ax: f32, ay: f32, az: f32, wx: f32, wy: f32, wz: f32,
    }
    Image("vit_img_sample_t") {
        cam_index: u32, timestamp: i64, data: *mut u8, width: u32, height: u32, stride: u32,
        size: u32, format: u32, mask_count: u32, masks: *mut c_void,
    }
    PoseData("vit_pose_data_t") {
        timestamp: i64, px: f32, py: f32, pz: f32, ox: f32, oy: f32, oz: f32, ow: f32,
        vx: f32, vy: f32, vz: f32,
    }
    CameraCalibration("vit_camera_calibration_t") {
        camera_index: u32, width: i32, height: i32, frequency: f64, fx: f64, fy: f64, cx: f64,
        cy: f64, model: u32, distortion_count: u32, distortion: [f64; 32], transform: [f64; 16],
    }
    InertialCalibration("vit_inertial_calibration_t") {
        transform: [f64; 9], offset: [f64; 3], bias_std: [f64; 3], noise_std: [f64; 3],
    }
    ImuCalibration("vit_imu_calibration_t") {
        imu_index: u32, frequency: f64, accel: InertialCalibration, gyro: InertialCalibration,
    }
}

// LP64 little-endian x86-64 (layout check generator) and AArch64 (guest) agree.
const _: () = {
    assert!(size_of::<Config>() == 24 && size_of::<Extensions>() == 4);
    assert!(size_of::<Imu>() == 32 && size_of::<Image>() == 56);
    assert!(size_of::<PoseData>() == 48);
    assert!(size_of::<CameraCalibration>() == 448);
    assert!(size_of::<InertialCalibration>() == 144 && size_of::<ImuCalibration>() == 304);
};

#[cfg(target_arch = "x86_64")]
pub fn header_check() -> String {
    use std::fmt::Write;
    let mut source = String::from(
        "#define _POSIX_C_SOURCE 200809L\n#include <fcntl.h>\n#include <stddef.h>\n#include <vit_interface.h>\n",
    );
    let _ = writeln!(
        source,
        "_Static_assert(O_NOFOLLOW == {REPORT_NOFOLLOW}, \"O_NOFOLLOW\");"
    );
    for (name, value) in [
        ("VIT_HEADER_VERSION_MAJOR", VERSION[0]),
        ("VIT_HEADER_VERSION_MINOR", VERSION[1]),
        ("VIT_HEADER_VERSION_PATCH", VERSION[2]),
        ("VIT_IMAGE_FORMAT_L8", L8),
        (
            "VIT_TRACKER_EXTENSION_ADD_CAMERA_CALIBRATION",
            CAMERA_CALIBRATION,
        ),
        ("VIT_TRACKER_EXTENSION_ADD_IMU_CALIBRATION", IMU_CALIBRATION),
        ("VIT_CAMERA_DISTORTION_NONE", NO_DISTORTION),
        ("VIT_SUCCESS", 0),
    ] {
        let _ = writeln!(source, "_Static_assert({name} == {value}, \"{name}\");");
    }
    layout_checks(&mut source);
    source.push_str(
        "
#define CHECK(name, result, ...) \\
    _Static_assert(__builtin_types_compatible_p(PFN_##name, result (*)(__VA_ARGS__)), #name)
CHECK(vit_api_get_version, vit_result_t, uint32_t *, uint32_t *, uint32_t *);
CHECK(vit_tracker_create, vit_result_t, const vit_config_t *, vit_tracker_t **);
CHECK(vit_tracker_destroy, void, vit_tracker_t *);
CHECK(vit_tracker_has_image_format, vit_result_t, const vit_tracker_t *, vit_image_format_t, bool *);
CHECK(vit_tracker_get_supported_extensions, vit_result_t, const vit_tracker_t *, vit_tracker_extension_set_t *);
CHECK(vit_tracker_get_enabled_extensions, vit_result_t, const vit_tracker_t *, vit_tracker_extension_set_t *);
CHECK(vit_tracker_enable_extension, vit_result_t, vit_tracker_t *, vit_tracker_extension_t, bool);
CHECK(vit_tracker_start, vit_result_t, vit_tracker_t *);
CHECK(vit_tracker_stop, vit_result_t, vit_tracker_t *);
CHECK(vit_tracker_is_running, vit_result_t, const vit_tracker_t *, bool *);
CHECK(vit_tracker_push_imu_sample, vit_result_t, vit_tracker_t *, const vit_imu_sample_t *);
CHECK(vit_tracker_push_img_sample, vit_result_t, vit_tracker_t *, const vit_img_sample_t *);
CHECK(vit_tracker_add_imu_calibration, vit_result_t, vit_tracker_t *, const vit_imu_calibration_t *);
CHECK(vit_tracker_add_camera_calibration, vit_result_t, vit_tracker_t *, const vit_camera_calibration_t *);
CHECK(vit_tracker_pop_pose, vit_result_t, vit_tracker_t *, vit_pose_t **);
CHECK(vit_pose_destroy, void, vit_pose_t *);
CHECK(vit_pose_get_data, vit_result_t, const vit_pose_t *, vit_pose_data_t *);
",
    );
    source
}

#[cfg(target_arch = "aarch64")]
pub mod library {
    use super::*;
    use crate::protocol::{Result, require};
    use std::{ffi::CStr, ptr::NonNull};

    pub type Tracker = c_void;
    pub type Pose = c_void;

    unsafe extern "C" {
        fn dlopen(name: *const c_char, flags: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
    }

    struct Handle(NonNull<c_void>);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: This library handle was returned by dlopen and is owned here.
            unsafe { dlclose(self.0.as_ptr()) };
        }
    }

    impl Handle {
        fn symbol(&self, name: &CStr) -> Result<*mut c_void> {
            // SAFETY: The handle is live and the requested fixed name is NUL-terminated.
            let address = unsafe { dlsym(self.0.as_ptr(), name.as_ptr()) };
            require(
                !address.is_null(),
                format!("missing VIT export {}", name.to_string_lossy()),
            )?;
            Ok(address)
        }
    }

    macro_rules! functions {
        ($($field:ident => $symbol:literal ($($arg:ty),*) $(-> $result:ty)?);+ $(;)?) => {
            pub struct Api {
                $(
                    pub $field: unsafe extern "C" fn($($arg),*) $(-> $result)?,
                )+
                _handle: Handle,
            }

            impl Api {
                pub fn open() -> Result<Self> {
                    // SAFETY: The only runtime caller uses an immutable mount of the pinned ELF.
                    // RTLD_NOW binds all relocations up front; RTLD_LOCAL is zero on Linux.
                    let handle = Handle(NonNull::new(unsafe {
                        dlopen(c"/usr/lib/libbasalt.so.2.0.1".as_ptr(), 2)
                    }).ok_or("dlopen of pinned Basalt failed")?);
                    Ok(Self {
                        $(
                            // SAFETY: Exact exports of the pinned VIT 2.0.1 ELF, with signatures
                            // checked against the release header. Linux AArch64 dlsym addresses
                            // can represent function pointers, and the table owns the handle.
                            $field: unsafe {
                                std::mem::transmute::<*mut c_void, unsafe extern "C" fn($($arg),*) $(-> $result)?>(
                                    handle.symbol(CStr::from_bytes_with_nul(concat!($symbol, "\0").as_bytes())?)?,
                                )
                            },
                        )+
                        _handle: handle,
                    })
                }
            }
        };
    }

    functions! {
        version => "vit_api_get_version"(*mut u32, *mut u32, *mut u32) -> i32;
        create => "vit_tracker_create"(*const Config, *mut *mut Tracker) -> i32;
        destroy => "vit_tracker_destroy"(*mut Tracker);
        image_format => "vit_tracker_has_image_format"(*const Tracker, u32, *mut bool) -> i32;
        supported => "vit_tracker_get_supported_extensions"(*const Tracker, *mut Extensions) -> i32;
        enabled => "vit_tracker_get_enabled_extensions"(*const Tracker, *mut Extensions) -> i32;
        enable => "vit_tracker_enable_extension"(*mut Tracker, u32, bool) -> i32;
        start => "vit_tracker_start"(*mut Tracker) -> i32;
        stop => "vit_tracker_stop"(*mut Tracker) -> i32;
        running => "vit_tracker_is_running"(*const Tracker, *mut bool) -> i32;
        push_imu => "vit_tracker_push_imu_sample"(*mut Tracker, *const Imu) -> i32;
        push_img => "vit_tracker_push_img_sample"(*mut Tracker, *const Image) -> i32;
        add_imu => "vit_tracker_add_imu_calibration"(*mut Tracker, *const ImuCalibration) -> i32;
        add_camera => "vit_tracker_add_camera_calibration"(*mut Tracker, *const CameraCalibration) -> i32;
        pop => "vit_tracker_pop_pose"(*mut Tracker, *mut *mut Pose) -> i32;
        release => "vit_pose_destroy"(*mut Pose);
        data => "vit_pose_get_data"(*const Pose, *mut PoseData) -> i32;
    }
}

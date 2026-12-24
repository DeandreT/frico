// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

//! OpenXR 1.0 layouts used by this Linux LP64 client. Signatures and layouts
//! follow the Khronos headers; the fixture independently uses those headers.

use std::ffi::{c_char, c_long, c_void};
use std::ptr;

pub type ResultCode = i32;
pub type Path = u64;
pub type Time = i64;
pub type SystemId = u64;
pub type Version = u64;

pub const SUCCESS: ResultCode = 0;
pub const SESSION_NOT_FOCUSED: ResultCode = 8;
pub const ERROR_PATH_UNSUPPORTED: ResultCode = -22;
pub const ERROR_ACTION_TYPE_MISMATCH: ResultCode = -27;
pub const ERROR_ACTIONSET_NOT_ATTACHED: ResultCode = -46;
pub const ERROR_ACTIONSETS_ALREADY_ATTACHED: ResultCode = -47;

pub const ACTION_BOOLEAN: u32 = 1;
pub const ACTION_FLOAT: u32 = 2;
pub const ACTION_POSE: u32 = 4;
pub const LOCAL: u32 = 2;
pub const PRIMARY_STEREO: u32 = 2;
pub const HEAD_MOUNTED_DISPLAY: u32 = 1;
pub const API_VERSION_1_0: Version = 1 << 48;

pub const ORIENTATION_VALID: u64 = 1;
pub const POSITION_VALID: u64 = 2;
pub const ORIENTATION_TRACKED: u64 = 4;
pub const POSITION_TRACKED: u64 = 8;

pub const EVENT_SESSION_STATE_CHANGED: u32 = 18;
pub const EVENT_INTERACTION_PROFILE_CHANGED: u32 = 52;

// XR_DEFINE_HANDLE uses a distinct opaque pointer for each handle on LP64.
macro_rules! handles {
    ($($handle:ident => $opaque:ident),+ $(,)?) => {
        $(pub enum $opaque {}
          pub type $handle = *mut $opaque;)+
    };
}
handles!(
    Instance => InstanceOpaque,
    Session => SessionOpaque,
    ActionSet => ActionSetOpaque,
    Action => ActionOpaque,
    Space => SpaceOpaque,
);

// In these structures the zeroed representation is valid for each field.
// Initialize structure type explicitly and leave the unused extension chain null.
macro_rules! xr_struct {
    ($name:ident, $ty:literal, {$($field:ident: $field_ty:ty,)*}) => {
        #[repr(C)]
        pub struct $name {
            pub ty: u32,
            pub next: *const c_void,
            $(pub $field: $field_ty,)*
        }

        impl Default for $name {
            fn default() -> Self {
                // SAFETY: Declared fields are C scalars, pointers, arrays, or
                // repr(C) aggregates of those types, all valid when zeroed.
                Self { ty: $ty, ..unsafe { std::mem::zeroed() } }
            }
        }
    };
}

xr_struct!(ExtensionProperties, 2, {
    name: [u8; 128],
    version: u32,
});

#[repr(C)]
pub struct ApplicationInfo {
    pub application_name: [u8; 128],
    pub application_version: u32,
    pub engine_name: [u8; 128],
    pub engine_version: u32,
    pub api_version: Version,
}

xr_struct!(InstanceCreateInfo, 3, {
    create_flags: u64,
    application_info: ApplicationInfo,
    enabled_layer_count: u32,
    enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    enabled_extension_names: *const *const c_char,
});

xr_struct!(InstanceProperties, 32, {
    runtime_version: Version,
    runtime_name: [u8; 128],
});

xr_struct!(SystemGetInfo, 4, {
    form_factor: u32,
});

#[repr(C)]
pub struct SystemGraphicsProperties {
    pub max_swapchain_image_height: u32,
    pub max_swapchain_image_width: u32,
    pub max_layer_count: u32,
}

#[repr(C)]
pub struct SystemTrackingProperties {
    pub orientation_tracking: u32,
    pub position_tracking: u32,
}

xr_struct!(SystemProperties, 5, {
    system_id: SystemId,
    vendor_id: u32,
    system_name: [u8; 256],
    graphics_properties: SystemGraphicsProperties,
    tracking_properties: SystemTrackingProperties,
});

xr_struct!(SessionCreateInfo, 8, {
    create_flags: u64,
    system_id: SystemId,
});

xr_struct!(SessionBeginInfo, 10, {
    view_configuration: u32,
});

xr_struct!(EventDataBuffer, 16, {
    varying: [u8; 4000],
});

#[repr(C)]
pub struct EventDataSessionStateChanged {
    pub ty: u32,
    pub next: *const c_void,
    pub session: Session,
    pub state: u32,
    pub time: Time,
}

xr_struct!(ActionSetCreateInfo, 28, {
    name: [u8; 64],
    localized_name: [u8; 128],
    priority: u32,
});

xr_struct!(ActionCreateInfo, 29, {
    name: [u8; 64],
    action_type: u32,
    subaction_count: u32,
    subaction_paths: *const Path,
    localized_name: [u8; 128],
});

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ActionSuggestedBinding {
    pub action: Action,
    pub binding: Path,
}

xr_struct!(InteractionProfileSuggestedBinding, 51, {
    profile: Path,
    binding_count: u32,
    bindings: *const ActionSuggestedBinding,
});

xr_struct!(SessionActionSetsAttachInfo, 60, {
    action_set_count: u32,
    action_sets: *const ActionSet,
});

#[repr(C)]
pub struct ActiveActionSet {
    pub action_set: ActionSet,
    pub subaction_path: Path,
}

xr_struct!(ActionsSyncInfo, 61, {
    active_action_set_count: u32,
    active_action_sets: *const ActiveActionSet,
});

xr_struct!(InteractionProfileState, 53, {
    profile: Path,
});

xr_struct!(ActionStateGetInfo, 58, {
    action: Action,
    subaction_path: Path,
});

xr_struct!(ActionStateBoolean, 23, {
    current: u32,
    changed_since_last_sync: u32,
    last_change_time: Time,
    is_active: u32,
});

xr_struct!(ActionStateFloat, 24, {
    current: f32,
    changed_since_last_sync: u32,
    last_change_time: Time,
    is_active: u32,
});

xr_struct!(ActionStatePose, 27, {
    is_active: u32,
});

#[repr(C)]
#[derive(Default)]
pub struct Pose {
    pub orientation: [f32; 4], // XrQuaternionf: x, y, z, w
    pub position: [f32; 3],    // XrVector3f: x, y, z
}

impl Pose {
    pub const IDENTITY: Self = Self {
        orientation: [0.0, 0.0, 0.0, 1.0],
        position: [0.0; 3],
    };
}

xr_struct!(ActionSpaceCreateInfo, 38, {
    action: Action,
    subaction_path: Path,
    pose: Pose,
});

xr_struct!(ReferenceSpaceCreateInfo, 37, {
    reference_space_type: u32,
    pose: Pose,
});

xr_struct!(SpaceLocation, 42, {
    flags: u64,
    pose: Pose,
});

#[repr(C)]
#[derive(Default)]
pub struct Timespec {
    pub sec: c_long,
    pub nsec: c_long,
}

pub fn c_name<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut fixed = [0; N];
    fixed[..bytes.len()].copy_from_slice(bytes);
    fixed
}

pub fn optional_slice_ptr<T>(values: &[T]) -> *const T {
    if values.is_empty() {
        ptr::null()
    } else {
        values.as_ptr()
    }
}

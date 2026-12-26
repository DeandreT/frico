// SPDX-License-Identifier: MIT

use crate::{
    ffi::*,
    loader::{Loader, xr_proc},
    queries,
};
use alloc::vec::Vec;
use core::{
    ffi::{CStr, c_char, c_void},
    ptr,
};

const HAND: &CStr = c"XR_EXT_hand_tracking";
const EYE: &CStr = c"XR_EXT_eye_gaze_interaction";
const PRESENCE: &CStr = c"XR_EXT_user_presence";
const PICO: &CStr = c"XR_BD_controller_interaction";
const GENERIC: &CStr = c"XR_KHR_generic_controller";
const HEADLESS: &CStr = c"XR_MND_headless";
const REFRESH: &CStr = c"XR_FB_display_refresh_rate";

pub(crate) struct Report {
    pub raw: FricoXrReport,
    pub extensions: Vec<FricoXrExtensionEntry>,
}

impl Report {
    pub fn exit_code(&self) -> i32 {
        let success = if self.raw.pico4_identity_requested {
            self.raw.pico4_identity_passed
        } else {
            self.raw.runtime_available
        };
        i32::from(!success)
    }

    pub fn render(&self, json: bool) -> Vec<u8> {
        crate::report::render(&self.raw, &self.extensions, json)
    }
}

pub(crate) fn report_defaults(require_pico4: bool) -> FricoXrReport {
    FricoXrReport {
        orientation_tracking: FRICO_XR_TRISTATE_UNAVAILABLE,
        position_tracking: FRICO_XR_TRISTATE_UNAVAILABLE,
        hand_tracking_supported: FRICO_XR_TRISTATE_UNAVAILABLE,
        eye_gaze_interaction_supported: FRICO_XR_TRISTATE_UNAVAILABLE,
        user_presence_supported: FRICO_XR_TRISTATE_UNAVAILABLE,
        pico4_identity_requested: require_pico4,
        profile_checks: queries::default_profiles(),
        ..Default::default()
    }
}

pub(crate) fn c_bytes(chars: &[c_char]) -> &[u8] {
    // c_char can be signed or unsigned; as_bytes preserves the original bytes.
    let (_, bytes, _) = unsafe { chars.align_to::<u8>() };
    let len = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    &bytes[..len]
}

pub(crate) fn copy_name(dst: &mut [c_char], source: &[u8]) {
    let cap = dst.len() - 1;
    for (dest, &byte) in dst[..cap].iter_mut().zip(source) {
        *dest = (if byte < 0x20 || byte == 0x7f {
            b' '
        } else {
            byte
        }) as c_char;
    }
}

pub(crate) fn valid_name(source: &[c_char]) -> Option<Vec<u8>> {
    let name = c_bytes(source);
    (name.len() < source.len()
        && name.iter().any(|&c| c != b' ')
        && name.iter().all(|&c| c >= 0x20 && c != 0x7f))
    .then(|| name.to_vec())
}

pub(crate) fn find_extension<'a>(
    entries: &'a [FricoXrExtensionEntry],
    name: &[u8],
) -> Option<&'a FricoXrExtensionEntry> {
    entries.iter().find(|entry| c_bytes(&entry.name) == name)
}

fn identity(
    report: &FricoXrReport,
    runtime: Option<&[u8]>,
    system: Option<&[u8]>,
) -> FricoXrPico4IdentityStatus {
    if !report.loader_available || !report.runtime_available {
        return FRICO_XR_PICO4_IDENTITY_FAILED_NO_RUNTIME;
    }
    let Some(runtime) = runtime else {
        return FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES;
    };
    if !report.hmd_available {
        return FRICO_XR_PICO4_IDENTITY_FAILED_NO_HMD;
    }
    let Some(system) = system else {
        return FRICO_XR_PICO4_IDENTITY_FAILED_MISSING_PROPERTIES;
    };
    const SIMULATED: &[&[u8]] = &[
        b"simulated",
        b"simulator",
        b"dummy",
        b"mock",
        b"fixture",
        b"fake",
        b"stub",
        b"emulat",
        b"synthetic",
        b"virtual hmd",
        b"null hmd",
        b"test hmd",
    ];
    if [runtime, system].iter().any(|name| {
        SIMULATED.iter().any(|token| {
            name.windows(token.len())
                .any(|part| part.eq_ignore_ascii_case(token))
        })
    }) {
        return FRICO_XR_PICO4_IDENTITY_REJECTED_SIMULATED;
    }
    let valid_tag = runtime
        .strip_prefix(b"Monado(XRT) by Collabora et al '")
        .and_then(|tag| tag.strip_suffix(b"'"))
        .is_some_and(|tag| {
            let tag = tag
                .strip_prefix(b"v")
                .or_else(|| tag.strip_prefix(b"V"))
                .unwrap_or(tag);
            tag.first().is_some_and(u8::is_ascii_digit)
                && tag
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_+".contains(c))
        });
    if valid_tag && system == b"Monado: PICO 4" {
        FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO
    } else {
        FRICO_XR_PICO4_IDENTITY_REJECTED_UNRECOGNIZED
    }
}

fn enumerate_extensions(
    loader: &Loader,
    report: &mut FricoXrReport,
) -> Option<Vec<FricoXrExtensionEntry>> {
    let Some(enumerate) = xr_proc!(
        loader,
        ptr::null_mut(),
        "xrEnumerateInstanceExtensionProperties",
        PFN_xrEnumerateInstanceExtensionProperties
    ) else {
        missing_global(report);
        return None;
    };
    let mut count = 0;
    report.enumerate_extensions_result =
        unsafe { enumerate(ptr::null(), 0, &mut count, ptr::null_mut()) };
    report.has_enumerate_extensions_result = true;
    if report.enumerate_extensions_result < 0 {
        return None;
    }
    if count > FRICO_XR_MAX_EXTENSIONS {
        report.extensions_truncated = true;
        report.enumerate_extensions_result = XR_ERROR_LIMIT_REACHED;
        return None;
    }
    if count == 0 {
        return Some(Vec::new());
    }
    let mut raw = Vec::new();
    raw.try_reserve_exact(count as usize).ok()?;
    raw.resize(
        count as usize,
        XrExtensionProperties {
            type_: XR_TYPE_EXTENSION_PROPERTIES,
            ..Default::default()
        },
    );
    let mut written = 0;
    report.enumerate_extensions_result =
        unsafe { enumerate(ptr::null(), count, &mut written, raw.as_mut_ptr()) };
    if report.enumerate_extensions_result < 0 {
        return None;
    }
    raw.truncate(written as usize);
    let mut entries = Vec::new();
    entries.try_reserve_exact(raw.len()).ok()?;
    for extension in raw {
        let mut entry = FricoXrExtensionEntry {
            version: extension.extensionVersion,
            ..Default::default()
        };
        copy_name(&mut entry.name, c_bytes(&extension.extensionName));
        entries.push(entry);
    }
    entries.sort_unstable_by(|left, right| c_bytes(&left.name).cmp(c_bytes(&right.name)));
    Some(entries)
}

fn missing_global(report: &mut FricoXrReport) {
    report.loader_status = FRICO_XR_LOADER_STATUS_SYMBOL_MISSING;
    report.loader_available = false;
}

struct Instance<'a> {
    loader: &'a Loader,
    handle: XrInstance,
    destroy: PFN_xrDestroyInstance,
}

impl Drop for Instance<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null()
            && let Some(destroy) = self.destroy
        {
            unsafe { destroy(self.handle) };
        }
    }
}

fn create_instance(
    create: unsafe extern "C" fn(*const XrInstanceCreateInfo, *mut XrInstance) -> XrResult,
    pref: FricoXrApiPreference,
    names: &[&CStr],
    next: *const c_void,
) -> (XrResult, XrInstance, u16) {
    let names: Vec<_> = names.iter().map(|name| name.as_ptr()).collect();
    let mut info = XrInstanceCreateInfo {
        type_: XR_TYPE_INSTANCE_CREATE_INFO,
        next,
        enabledExtensionCount: names.len() as u32,
        enabledExtensionNames: if names.is_empty() {
            ptr::null()
        } else {
            names.as_ptr()
        },
        ..Default::default()
    };
    copy_name(&mut info.applicationInfo.applicationName, b"frico-xr-probe");
    info.applicationInfo.applicationVersion = 1;
    copy_name(&mut info.applicationInfo.engineName, b"frico");
    info.applicationInfo.engineVersion = 1;

    let mut attempt = |minor: u16| {
        let mut instance = ptr::null_mut();
        info.applicationInfo.apiVersion = (1u64 << 48) | (u64::from(minor) << 32);
        let result = unsafe { create(&info, &mut instance) };
        (result, instance, minor)
    };
    let first = attempt(u16::from(pref != FRICO_XR_API_1_0));
    if first.0 == XR_ERROR_API_VERSION_UNSUPPORTED
        && pref != FRICO_XR_API_1_0
        && pref != FRICO_XR_API_1_1
    {
        attempt(0)
    } else {
        first
    }
}

#[cfg(target_os = "android")]
fn init_android(loader: &Loader, opts: &FricoXrProbeOptions, report: &mut FricoXrReport) -> bool {
    if !opts.android_vm.is_null()
        && !opts.android_context.is_null()
        && let Some(init) = xr_proc!(
            loader,
            ptr::null_mut(),
            "xrInitializeLoaderKHR",
            PFN_xrInitializeLoaderKHR
        )
    {
        let info = XrLoaderInitInfoAndroidKHR {
            type_: XR_TYPE_LOADER_INIT_INFO_ANDROID_KHR,
            applicationVM: opts.android_vm,
            applicationContext: opts.android_context,
            ..Default::default()
        };
        report.android_init_attempted = true;
        report.android_init_result = unsafe { init(ptr::from_ref(&info).cast()) };
        return report.android_init_result >= 0;
    }
    true
}

fn probe_instance(
    loader: &Loader,
    opts: &FricoXrProbeOptions,
    report: &mut FricoXrReport,
    extensions: &[FricoXrExtensionEntry],
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let has = |name: &CStr| find_extension(extensions, name.to_bytes()).is_some();
    if let Some(entry) = find_extension(extensions, REFRESH.to_bytes()) {
        report.refresh_rate_extension_advertised = true;
        report.refresh_rate_extension_version = entry.version;
    }
    report.headless_extension_advertised = has(HEADLESS);

    #[cfg(target_os = "android")]
    let android = XrInstanceCreateInfoAndroidKHR {
        type_: XR_TYPE_INSTANCE_CREATE_INFO_ANDROID_KHR,
        applicationVM: opts.android_vm,
        applicationActivity: opts.android_context,
        ..Default::default()
    };
    #[cfg(target_os = "android")]
    let (minimal, next): (&[&CStr], *const c_void) = if !opts.android_vm.is_null()
        && !opts.android_context.is_null()
        && has(c"XR_KHR_android_create_instance")
    {
        (
            &[c"XR_KHR_android_create_instance"],
            ptr::from_ref(&android).cast(),
        )
    } else {
        (&[], ptr::null())
    };
    #[cfg(not(target_os = "android"))]
    let (minimal, next): (&[&CStr], *const c_void) = (&[], ptr::null());

    let mut selected = minimal.to_vec();
    selected.extend(
        [HAND, EYE, PRESENCE, PICO, GENERIC]
            .into_iter()
            .filter(|name| has(name)),
    );
    if opts.query_headless_refresh_rates
        && report.headless_extension_advertised
        && report.refresh_rate_extension_advertised
    {
        selected.extend([HEADLESS, REFRESH]);
    }

    let Some(create) = xr_proc!(
        loader,
        ptr::null_mut(),
        "xrCreateInstance",
        PFN_xrCreateInstance
    ) else {
        missing_global(report);
        return (None, None);
    };
    let mut created = create_instance(create, opts.api_preference, &selected, next);
    if selected.len() > minimal.len()
        && matches!(
            created.0,
            XR_ERROR_EXTENSION_NOT_PRESENT
                | XR_ERROR_EXTENSION_DEPENDENCY_NOT_ENABLED
                | XR_ERROR_INITIALIZATION_FAILED
        )
    {
        created = create_instance(create, opts.api_preference, minimal, next);
        if created.0 >= 0 {
            selected.truncate(minimal.len());
            report.create_instance_fallback_minimal = true;
        }
    }
    let (result, handle, minor) = created;
    report.create_instance_result = result;
    report.has_create_instance_result = true;
    if result < 0 {
        return (None, None);
    }
    let enabled = |name: &CStr| selected.contains(&name);
    report.runtime_available = true;
    report.has_negotiated_api_version = true;
    report.negotiated_api_major = 1;
    report.negotiated_api_minor = minor;
    let instance = Instance {
        loader,
        handle,
        destroy: xr_proc!(loader, handle, "xrDestroyInstance", PFN_xrDestroyInstance),
    };
    let runtime = instance_properties(&instance, report);
    queries::profiles(
        loader,
        handle,
        minor >= 1 || enabled(PICO),
        enabled(GENERIC),
        report,
    );
    let system = queries::get_system(loader, handle, report);
    let system_name = if let Some(system) = system {
        let name = queries::system_properties(
            loader,
            handle,
            system,
            [enabled(HAND), enabled(EYE), enabled(PRESENCE)],
            report,
        );
        queries::stereo(loader, handle, system, report);
        queries::refresh(
            loader,
            handle,
            system,
            opts.query_headless_refresh_rates,
            enabled(HEADLESS) && enabled(REFRESH),
            report,
        );
        name
    } else {
        report.refresh_query_status = FRICO_XR_REFRESH_SKIPPED_NO_HMD;
        None
    };
    (runtime, system_name)
}

/// Standalone startup only. No extensions, bindings, sessions or graphics calls.
/// Inspect the runtime's own IPC connection before destroying the instance.
#[cfg(feature = "identity")]
pub fn standalone_identity(peer: impl FnOnce() -> bool) -> bool {
    let mut report = report_defaults(true);
    let opts = FricoXrProbeOptions {
        loader_library_path: c"/usr/lib/libopenxr_loader.so.1".as_ptr(),
        ..Default::default()
    };
    let loader = unsafe { Loader::open(&opts, &mut report) };
    let Some(create) = xr_proc!(
        loader,
        ptr::null_mut(),
        "xrCreateInstance",
        PFN_xrCreateInstance
    ) else {
        return false;
    };
    let (result, handle, _) = create_instance(create, FRICO_XR_API_AUTO, &[], ptr::null());
    if result != XR_SUCCESS || handle.is_null() {
        return false;
    }
    report.runtime_available = true;
    let instance = Instance {
        loader: &loader,
        handle,
        destroy: xr_proc!(loader, handle, "xrDestroyInstance", PFN_xrDestroyInstance),
    };
    let runtime = instance_properties(&instance, &mut report);
    let system = queries::get_system(&loader, handle, &mut report)
        .and_then(|id| queries::system_properties(&loader, handle, id, [false; 3], &mut report));
    instance.destroy.is_some()
        && report.instance_properties_result == XR_SUCCESS
        && report.get_system_result == XR_SUCCESS
        && report.system_properties_result == XR_SUCCESS
        // A PICO 4 can keep its name after falling back to orientation only.
        && report.has_system_properties
        && report.orientation_tracking == FRICO_XR_TRISTATE_TRUE
        && report.position_tracking == FRICO_XR_TRISTATE_TRUE
        && identity(&report, runtime.as_deref(), system.as_deref())
            == FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO
        && peer()
}

fn instance_properties(instance: &Instance<'_>, report: &mut FricoXrReport) -> Option<Vec<u8>> {
    let query = xr_proc!(
        instance.loader,
        instance.handle,
        "xrGetInstanceProperties",
        PFN_xrGetInstanceProperties
    )?;
    let mut props = XrInstanceProperties {
        type_: XR_TYPE_INSTANCE_PROPERTIES,
        ..Default::default()
    };
    report.instance_properties_result = unsafe { query(instance.handle, &mut props) };
    if report.instance_properties_result < 0 {
        return None;
    }
    report.has_instance_properties = true;
    if !report.pico4_identity_requested {
        copy_name(&mut report.runtime_name, c_bytes(&props.runtimeName));
    }
    report.runtime_version_major = (props.runtimeVersion >> 48) as u16;
    report.runtime_version_minor = (props.runtimeVersion >> 32) as u16;
    report.runtime_version_patch = props.runtimeVersion as u32;
    valid_name(&props.runtimeName)
}

pub(crate) unsafe fn run(opts: &FricoXrProbeOptions) -> Report {
    let mut raw = report_defaults(opts.require_pico4);
    let loader = unsafe { Loader::open(opts, &mut raw) };
    let available = raw.loader_available;
    #[cfg(target_os = "android")]
    let available = available && init_android(&loader, opts, &mut raw);
    let mut extensions = Vec::new();
    let mut names = (None, None);
    if available && let Some(entries) = enumerate_extensions(&loader, &mut raw) {
        raw.extension_count = entries.len() as u32;
        names = probe_instance(&loader, opts, &mut raw, &entries);
        extensions = entries;
    }
    if opts.require_pico4 {
        raw.pico4_identity_status = identity(&raw, names.0.as_deref(), names.1.as_deref());
        raw.pico4_identity_passed =
            raw.pico4_identity_status == FRICO_XR_PICO4_IDENTITY_MATCHED_MONADO;
    }
    Report { raw, extensions }
}

// SPDX-License-Identifier: MIT
//! Test-only, graphics-free XR_MND_headless lifecycle and simulated pose checks.

#[path = "../abi.rs"]
mod abi;
#[path = "../dispatch.rs"]
mod dispatch;
mod profiles;
mod report;
mod session;
#[path = "../xr_values.rs"]
mod xr_values;

use core::{
    ffi::CStr,
    ptr::{null, null_mut},
};
use std::{io, process::ExitCode};

use crate::{
    abi::*,
    dispatch::{XrLoader, call, proc_address},
    report::{Code, Report},
    xr_values::{chars, copy_name, name, succeeded},
};

struct Instance<'a> {
    loader: &'a XrLoader,
    handle: XrInstance,
    destroy: PFN_xrDestroyInstance,
}

impl Instance<'_> {
    fn proc(&self, symbol: &CStr) -> PFN_xrVoidFunction {
        self.loader.proc(self.handle, symbol)
    }

    fn system(&self, report: &mut Report) -> Option<XrSystemId> {
        if let Some(properties) = proc_address!(
            self.proc(c"xrGetInstanceProperties"),
            PFN_xrGetInstanceProperties
        ) {
            let mut info = XrInstanceProperties {
                type_: XR_TYPE_INSTANCE_PROPERTIES,
                ..Default::default()
            };
            if succeeded(call!(Some(properties); self.handle, &mut info)) {
                report.runtime_name = name(&info.runtimeName);
                report.runtime_version = Some(format!(
                    "{}.{}.{}",
                    info.runtimeVersion >> 48,
                    (info.runtimeVersion >> 32) & 0xffff,
                    info.runtimeVersion & 0xffff_ffff
                ));
            }
        }
        let get_system = proc_address!(self.proc(c"xrGetSystem"), PFN_xrGetSystem)?;
        let info = XrSystemGetInfo {
            type_: XR_TYPE_SYSTEM_GET_INFO,
            formFactor: XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY,
            ..Default::default()
        };
        let mut system = 0;
        let result = call!(Some(get_system); self.handle, &info, &mut system);
        report.get_system_result = Some(Code(result));
        if !succeeded(result) || system == 0 {
            return None;
        }
        if let Some(properties) = proc_address!(
            self.proc(c"xrGetSystemProperties"),
            PFN_xrGetSystemProperties
        ) {
            let mut info = XrSystemProperties {
                type_: XR_TYPE_SYSTEM_PROPERTIES,
                ..Default::default()
            };
            let result = call!(Some(properties); self.handle, system, &mut info);
            report.get_system_properties_result = Some(Code(result));
            if succeeded(result) {
                report.system_name = name(&info.systemName);
                report.orientation_tracking =
                    info.trackingProperties.orientationTracking == XR_TRUE;
                report.position_tracking = info.trackingProperties.positionTracking == XR_TRUE;
            }
        }
        if let Some(views) = proc_address!(
            self.proc(c"xrEnumerateViewConfigurationViews"),
            PFN_xrEnumerateViewConfigurationViews
        ) {
            let mut count = 0;
            let result = call!(Some(views); self.handle, system, XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO, 0, &mut count, null_mut());
            if succeeded(result) && (1..=8).contains(&count) {
                let mut output = [XrViewConfigurationView {
                    type_: XR_TYPE_VIEW_CONFIGURATION_VIEW,
                    ..Default::default()
                }; 8];
                let result = call!(Some(views); self.handle, system, XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO,
                    count, &mut report.stereo_view_count, output.as_mut_ptr());
                if !succeeded(result) {
                    report.stereo_view_count = 0;
                } else if report.stereo_view_count > 0 {
                    report.recommended_view_size = [
                        output[0].recommendedImageRectWidth,
                        output[0].recommendedImageRectHeight,
                    ];
                }
            }
        }
        Some(system)
    }
}

impl Drop for Instance<'_> {
    fn drop(&mut self) {
        if let Some(destroy) = self.destroy {
            call!(Some(destroy); self.handle);
        }
    }
}

fn create_instance<'a>(loader: &'a XrLoader, report: &mut Report) -> Option<Instance<'a>> {
    let enumerate = proc_address!(
        loader.proc(null_mut(), c"xrEnumerateInstanceExtensionProperties"),
        PFN_xrEnumerateInstanceExtensionProperties
    );
    report.loader_ok = enumerate.is_some();
    let result = call!(Some(enumerate?); null(), 0, &mut report.extension_count, null_mut());
    report.enumerate_extensions_result = Code(result);
    if !succeeded(result) || !(1..=2048).contains(&report.extension_count) {
        return None;
    }
    let mut extensions = vec![
        XrExtensionProperties {
            type_: XR_TYPE_EXTENSION_PROPERTIES,
            ..Default::default()
        };
        report.extension_count as usize
    ];
    let mut count = 0;
    let result =
        call!(enumerate; null(), report.extension_count, &mut count, extensions.as_mut_ptr());
    report.enumerate_extensions_result = Code(result);
    if !succeeded(result) {
        return None;
    }
    let advertised = |extension: &CStr| {
        extensions
            .iter()
            .take(count as usize)
            .any(|properties| chars(&properties.extensionName) == extension.to_bytes())
    };
    let names = [
        c"XR_MND_headless",
        c"XR_KHR_convert_timespec_time",
        c"XR_BD_controller_interaction",
        c"XR_FB_display_refresh_rate",
    ];
    [
        report.headless_extension_advertised,
        report.timespec_extension_advertised,
        report.bd_controller_extension_advertised,
        report.refresh_extension_advertised,
    ] = names.map(advertised);
    if !report.headless_extension_advertised {
        return None;
    }
    let enabled: Vec<_> = names
        .into_iter()
        .filter(|name| advertised(name))
        .map(CStr::as_ptr)
        .collect();
    let mut info = XrInstanceCreateInfo {
        type_: XR_TYPE_INSTANCE_CREATE_INFO,
        enabledExtensionCount: enabled.len() as u32,
        enabledExtensionNames: enabled.as_ptr(),
        ..Default::default()
    };
    copy_name(
        &mut info.applicationInfo.applicationName,
        b"frico-xr-headless-check",
    );
    copy_name(&mut info.applicationInfo.engineName, b"frico");
    info.applicationInfo.applicationVersion = 1;
    info.applicationInfo.engineVersion = 1;

    let create = proc_address!(
        loader.proc(null_mut(), c"xrCreateInstance"),
        PFN_xrCreateInstance
    )?;
    let mut handle = null_mut();
    let mut version = "1.1";
    info.applicationInfo.apiVersion = stereo_xr_api_1_1;
    if info.applicationInfo.apiVersion == 0 {
        version = "1.0";
        info.applicationInfo.apiVersion = stereo_xr_api_1_0;
    }
    let mut result = call!(Some(create); &info, &mut handle);
    if version == "1.1" && result == XR_ERROR_API_VERSION_UNSUPPORTED {
        version = "1.0";
        info.applicationInfo.apiVersion = stereo_xr_api_1_0;
        handle = null_mut();
        result = call!(Some(create); &info, &mut handle);
    }
    report.create_instance_result = Some(Code(result));
    if !succeeded(result) || handle.is_null() {
        return None;
    }
    report.negotiated_api_version = Some(version);
    Some(Instance {
        loader,
        handle,
        destroy: proc_address!(
            loader.proc(handle, c"xrDestroyInstance"),
            PFN_xrDestroyInstance
        ),
    })
}

fn run(report: &mut Report) -> Option<()> {
    let loader = XrLoader::open()?;
    let instance = create_instance(&loader, report)?;
    let system = instance.system(report)?;
    profiles::check(&instance, report);
    let mut session = session::Session::create(&instance, system, report)?;
    session.check(report);
    Some(())
}

fn main() -> ExitCode {
    let mut report = Report::new();
    run(&mut report);
    let passed = report.finish();
    use io::Write;
    let mut output = io::stdout().lock();
    if serde_json::to_writer_pretty(&mut output, &report).is_ok()
        && writeln!(output).is_ok()
        && passed
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

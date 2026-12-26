// SPDX-License-Identifier: MIT
//! OpenXR instance negotiation and the graphics-enabled session boundary.

use alloc::{format, vec};
use core::{
    ffi::CStr,
    ptr::{null, null_mut},
};

pub(crate) use crate::xr_values::name;
use crate::{
    abi::*,
    dispatch::{XrLoader, call, dispatch_table, proc_address},
    options::Mode,
    report::{Report, XrCode, succeeded},
    xr_values::{chars, copy_name},
};

pub(crate) const MAX_VIEW_DIMENSION: u32 = 8192;
pub(crate) const VULKAN_EXTENSION: &CStr = c"XR_KHR_vulkan_enable2";
const BD_EXTENSION: &CStr = c"XR_BD_controller_interaction";

dispatch_table!(GraphicsFns {
    requirements: PFN_xrGetVulkanGraphicsRequirements2KHR = c"xrGetVulkanGraphicsRequirements2KHR",
    create_instance: PFN_xrCreateVulkanInstanceKHR = c"xrCreateVulkanInstanceKHR",
    get_device: PFN_xrGetVulkanGraphicsDevice2KHR = c"xrGetVulkanGraphicsDevice2KHR",
    create_device: PFN_xrCreateVulkanDeviceKHR = c"xrCreateVulkanDeviceKHR",
    create_session: PFN_xrCreateSession = c"xrCreateSession",
});

pub(crate) struct Instance<'a> {
    pub loader: &'a XrLoader,
    pub handle: XrInstance,
    pub system: XrSystemId,
    pub sizes: [[u32; 2]; 2],
    destroy: PFN_xrDestroyInstance,
}

impl<'a> Instance<'a> {
    pub(crate) fn open(loader: &'a XrLoader, report: &mut Report) -> Result<Self, &'static str> {
        let enumerate = proc_address!(
            loader.proc(null_mut(), c"xrEnumerateInstanceExtensionProperties"),
            PFN_xrEnumerateInstanceExtensionProperties
        );
        if enumerate.is_none() {
            report.loader_ok = false;
            return Err("missing xrEnumerateInstanceExtensionProperties");
        }
        let mut count = 0;
        let mut code = call!(enumerate; null(), 0, &mut count, null_mut());
        report.enumerate_extensions_result = XrCode(code);
        report.extension_count = count;
        if !succeeded(code) {
            return Err("xrEnumerateInstanceExtensionProperties failed");
        }
        let mut bd_controller = false;
        if (1..=2048).contains(&count) {
            let mut extensions = vec![
                XrExtensionProperties {
                    type_: XR_TYPE_EXTENSION_PROPERTIES,
                    ..Default::default()
                };
                count as usize
            ];
            let mut written = 0;
            code = call!(enumerate; null(), count, &mut written, extensions.as_mut_ptr());
            report.enumerate_extensions_result = XrCode(code);
            if succeeded(code) {
                for extension in extensions.iter().take(written as usize) {
                    let name = chars(&extension.extensionName);
                    report.vulkan_enable2_advertised |= name == VULKAN_EXTENSION.to_bytes();
                    bd_controller |= name == BD_EXTENSION.to_bytes();
                }
            }
        }
        if !report.vulkan_enable2_advertised {
            return Err("XR_KHR_vulkan_enable2 not advertised (refusing headless fallback)");
        }

        let create = proc_address!(
            loader.proc(null_mut(), c"xrCreateInstance"),
            PFN_xrCreateInstance
        );
        if create.is_none() {
            return Err("");
        }
        let enabled = [VULKAN_EXTENSION.as_ptr(), BD_EXTENSION.as_ptr()];
        let mut info = XrInstanceCreateInfo {
            type_: XR_TYPE_INSTANCE_CREATE_INFO,
            enabledExtensionCount: if bd_controller { 2 } else { 1 },
            enabledExtensionNames: enabled.as_ptr(),
            ..Default::default()
        };
        copy_name(
            &mut info.applicationInfo.applicationName,
            b"frico-xr-stereo-frame",
        );
        copy_name(&mut info.applicationInfo.engineName, b"frico");
        info.applicationInfo.applicationVersion = 1;
        info.applicationInfo.engineVersion = 1;

        let mut handle = null_mut();
        let preferred = if stereo_xr_api_1_1 != 0 {
            stereo_xr_api_1_1
        } else {
            stereo_xr_api_1_0
        };
        info.applicationInfo.apiVersion = preferred;
        let mut code = call!(create; &info, &mut handle);
        if preferred != stereo_xr_api_1_0 && code == XR_ERROR_API_VERSION_UNSUPPORTED {
            info.applicationInfo.apiVersion = stereo_xr_api_1_0;
            code = call!(create; &info, &mut handle);
        }
        report.create_instance_result = Some(XrCode(code));
        if !succeeded(code) || handle.is_null() {
            return Err("xrCreateInstance failed");
        }
        report.negotiated_api_version =
            Some(if info.applicationInfo.apiVersion == stereo_xr_api_1_0 {
                "1.0"
            } else {
                "1.1"
            });
        let destroy = proc_address!(
            loader.proc(handle, c"xrDestroyInstance"),
            PFN_xrDestroyInstance
        );
        let mut instance = Self {
            loader,
            handle,
            system: 0,
            sizes: [[0; 2]; 2],
            destroy,
        };
        instance.query(report)?;
        Ok(instance)
    }

    pub(crate) fn proc(&self, name: &CStr) -> PFN_xrVoidFunction {
        self.loader.proc(self.handle, name)
    }

    fn query(&mut self, report: &mut Report) -> Result<(), &'static str> {
        let props = proc_address!(
            self.proc(c"xrGetInstanceProperties"),
            PFN_xrGetInstanceProperties
        );
        if props.is_some() {
            let mut info = XrInstanceProperties {
                type_: XR_TYPE_INSTANCE_PROPERTIES,
                ..Default::default()
            };
            if succeeded(call!(props; self.handle, &mut info)) {
                report.runtime_name = name(&info.runtimeName);
                let version = info.runtimeVersion;
                report.runtime_version = Some(format!(
                    "{}.{}.{}",
                    version >> 48,
                    (version >> 32) & 0xffff,
                    version & 0xffffffff
                ));
            }
        }
        let get = proc_address!(self.proc(c"xrGetSystem"), PFN_xrGetSystem);
        if get.is_none() {
            return Err("");
        }
        let info = XrSystemGetInfo {
            type_: XR_TYPE_SYSTEM_GET_INFO,
            formFactor: XR_FORM_FACTOR_HEAD_MOUNTED_DISPLAY,
            ..Default::default()
        };
        let code = call!(get; self.handle, &info, &mut self.system);
        report.get_system_result = Some(XrCode(code));
        if !succeeded(code) || self.system == 0 {
            return Err("xrGetSystem failed");
        }
        let props = proc_address!(
            self.proc(c"xrGetSystemProperties"),
            PFN_xrGetSystemProperties
        );
        #[cfg(feature = "fex-visible")]
        if props.is_none() {
            return Err("missing system properties");
        }
        if props.is_some() {
            let mut info = XrSystemProperties {
                type_: XR_TYPE_SYSTEM_PROPERTIES,
                ..Default::default()
            };
            let code = call!(props; self.handle, self.system, &mut info);
            report.get_system_properties_result = Some(XrCode(code));
            #[cfg(feature = "fex-visible")]
            if code != XR_SUCCESS || info.graphicsProperties.maxLayerCount < 3 {
                return Err("three composition layers required");
            }
            if succeeded(code) {
                report.system_name = name(&info.systemName);
                report.orientation_tracking =
                    info.trackingProperties.orientationTracking == XR_TRUE;
                report.position_tracking = info.trackingProperties.positionTracking == XR_TRUE;
            }
        }
        let enumerate = proc_address!(
            self.proc(c"xrEnumerateViewConfigurationViews"),
            PFN_xrEnumerateViewConfigurationViews
        );
        const STEREO: XrViewConfigurationType = XR_VIEW_CONFIGURATION_TYPE_PRIMARY_STEREO;
        #[cfg(feature = "fex-visible")]
        {
            let get = proc_address!(
                self.proc(c"xrGetViewConfigurationProperties"),
                PFN_xrGetViewConfigurationProperties
            );
            if get.is_none() {
                return Err("missing view configuration properties");
            }
            let mut props = XrViewConfigurationProperties {
                type_: XR_TYPE_VIEW_CONFIGURATION_PROPERTIES,
                ..Default::default()
            };
            let result = call!(get;self.handle,self.system,STEREO,&mut props);
            report.view_properties_result = Some(XrCode(result));
            if result != XR_SUCCESS
                || props.viewConfigurationType != STEREO
                || props.fovMutable != XR_TRUE
            {
                return Err("mutable primary stereo FOV required");
            }
            report.fov_mutable = true;
        }
        let mut count = 0;
        if enumerate.is_some()
            && succeeded(
                call!(enumerate; self.handle, self.system, STEREO, 0, &mut count, null_mut()),
            )
            && count == 2
        {
            let mut views = [XrViewConfigurationView {
                type_: XR_TYPE_VIEW_CONFIGURATION_VIEW,
                ..Default::default()
            }; 2];
            let mut written = 0;
            if succeeded(
                call!(enumerate; self.handle, self.system, STEREO, 2, &mut written, views.as_mut_ptr()),
            ) {
                report.stereo_view_count = written;
                if written == 2 {
                    self.sizes = views.map(|view| {
                        [
                            view.recommendedImageRectWidth,
                            view.recommendedImageRectHeight,
                        ]
                    });
                    report.recommended_view_size = self.sizes[0];
                    #[cfg(feature = "fex-visible")]
                    if self.sizes != [[896, 1007]; 2]
                        || views
                            .iter()
                            .any(|v| v.maxImageRectWidth < 896 || v.maxImageRectHeight < 1007)
                    {
                        return Err("unsupported guard view geometry");
                    }
                }
            }
        }
        if report.stereo_view_count != 2
            || !self
                .sizes
                .iter()
                .flatten()
                .all(|n| (1..=MAX_VIEW_DIMENSION).contains(n))
        {
            return Err("invalid runtime stereo view configuration");
        }
        Ok(())
    }

    pub(crate) fn graphics_version(
        &self,
        fns: &GraphicsFns,
        mode: Mode,
        report: &mut Report,
    ) -> Result<u32, &'static str> {
        if mode == Mode::NegativeMissingGraphicsReq {
            return Ok(stereo_vk_api_1_1);
        }
        let mut info = XrGraphicsRequirementsVulkan2KHR {
            type_: XR_TYPE_GRAPHICS_REQUIREMENTS_VULKAN2_KHR,
            ..Default::default()
        };
        let code = call!(fns.requirements; self.handle, self.system, &mut info);
        report.graphics_requirements_result = Some(XrCode(code));
        if !succeeded(code) {
            return Err("xrGetVulkanGraphicsRequirements2KHR failed");
        }
        let major = info.minApiVersionSupported >> 48;
        let minor = (info.minApiVersionSupported >> 32) & 0xffff;
        Ok(if major > 1 || (major == 1 && minor >= 2) {
            stereo_vk_api_1_2
        } else {
            stereo_vk_api_1_1
        })
    }
}

impl Drop for Instance<'_> {
    fn drop(&mut self) {
        if self.destroy.is_some() {
            call!(self.destroy; self.handle);
        }
    }
}

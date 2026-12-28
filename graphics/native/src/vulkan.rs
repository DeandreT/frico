// SPDX-License-Identifier: MIT

use crate::{abi::*, policy, prefix, put, render, text};
use ash::{Entry, Instance, vk};
use std::{ffi::CStr, fs::File, io::Read};

const INSTANCE_CALLS: &[&CStr] = &[
    c"vkDestroyInstance",
    c"vkEnumeratePhysicalDevices",
    c"vkGetPhysicalDeviceProperties2",
    c"vkGetPhysicalDeviceFeatures2",
    c"vkGetPhysicalDeviceQueueFamilyProperties",
    c"vkGetPhysicalDeviceMemoryProperties",
    c"vkEnumerateDeviceExtensionProperties",
    c"vkGetPhysicalDeviceFormatProperties2",
    c"vkCreateDevice",
    c"vkGetDeviceProcAddr",
];

struct Loader {
    entry: Entry,
    #[cfg(not(feature = "linked-vulkan"))]
    _library: libloading::os::unix::Library,
}

impl Loader {
    fn open() -> Result<Self, String> {
        #[cfg(feature = "linked-vulkan")]
        let loader = Self {
            entry: Entry::linked(),
        };
        #[cfg(not(feature = "linked-vulkan"))]
        let loader = {
            use libloading::os::unix::{Library, RTLD_LOCAL, RTLD_NOW};
            // The process's Vulkan loader search path is the same for both loader modes.
            let library = unsafe {
                Library::open(Some("libvulkan.so.1"), RTLD_NOW | RTLD_LOCAL)
                    .or_else(|_| Library::open(Some("libvulkan.so"), RTLD_NOW | RTLD_LOCAL))
            }
            .map_err(|e| format!("cannot dlopen libvulkan.so.1: {e}"))?;
            // The live library owns this Khronos export for the entire Entry lifetime.
            let proc =
                unsafe { library.get::<vk::PFN_vkGetInstanceProcAddr>(b"vkGetInstanceProcAddr") }
                    .map_err(|e| format!("libvulkan missing vkGetInstanceProcAddr: {e}"))?;
            Self {
                entry: unsafe {
                    Entry::from_static_fn(ash::StaticFn {
                        get_instance_proc_addr: *proc,
                    })
                },
                _library: library,
            }
        };
        for symbol in [
            c"vkEnumerateInstanceExtensionProperties",
            c"vkCreateInstance",
        ] {
            if !loader.has(vk::Instance::null(), symbol) {
                return Err(format!(
                    "Vulkan loader missing global symbol {}",
                    symbol.to_string_lossy()
                ));
            }
        }
        Ok(loader)
    }

    fn has(&self, instance: vk::Instance, symbol: &CStr) -> bool {
        unsafe { self.entry.get_instance_proc_addr(instance, symbol.as_ptr()) }.is_some()
    }
}

struct LiveInstance(Instance);
impl Drop for LiveInstance {
    fn drop(&mut self) {
        // The destructor export was verified and all child devices have been destroyed.
        unsafe { self.0.destroy_instance(None) };
    }
}

fn allocate<T: Default>(count: u32) -> Result<Vec<T>, vk::Result> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(count as usize)
        .map_err(|_| vk::Result::ERROR_OUT_OF_HOST_MEMORY)?;
    items.resize_with(count as usize, T::default);
    Ok(items)
}

fn collect<T: Default>(
    count: u32,
    fill: impl FnOnce(*mut u32, *mut T) -> vk::Result,
) -> Result<Vec<T>, vk::Result> {
    let mut items = allocate(count)?;
    if count != 0 {
        let mut read = count;
        let rc = fill(&mut read, items.as_mut_ptr());
        if rc != vk::Result::SUCCESS {
            return Err(rc);
        }
        items.truncate(read as usize);
    }
    Ok(items)
}

mod turnip;
pub use turnip::turnip_status;
mod dxvk;
pub use dxvk::dxvk_status;
mod status;
use status::{Extensions, Probe};
mod vkd3d;
pub use vkd3d::vkd3d_status;

fn instance_extensions(entry: &Entry) -> Option<FricoVkExtensionFlags> {
    let mut ext = FricoVkExtensionFlags::default();
    let mut count = 0;
    let call = entry.fp_v1_0().enumerate_instance_extension_properties;
    if unsafe { call(std::ptr::null(), &mut count, std::ptr::null_mut()) } != vk::Result::SUCCESS {
        return None;
    }
    let result = collect(count, |n, p| unsafe { call(std::ptr::null(), n, p) });
    for item in result.ok()? {
        match &*text(&item.extension_name) {
            "VK_KHR_surface" => ext.khr_surface = true,
            "VK_KHR_display" => ext.khr_display = true,
            "VK_EXT_direct_mode_display" => ext.ext_direct_mode_display = true,
            "VK_EXT_acquire_drm_display" => ext.ext_acquire_drm_display = true,
            _ => (),
        }
    }
    Some(ext)
}

fn device_extensions(
    instance: &Instance,
    gpu: vk::PhysicalDevice,
    ext: &mut FricoVkExtensionFlags,
    extra: &mut Extensions,
) {
    let call = instance.fp_v1_0().enumerate_device_extension_properties;
    ext.device_extensions_attempted = true;
    // Keep the existing two attempts when the returned extension list grows.
    for _ in 0..2 {
        let mut count = 0;
        let rc = unsafe { call(gpu, std::ptr::null(), &mut count, std::ptr::null_mut()) };
        ext.device_extensions_enum_result = rc.as_raw();
        if rc != vk::Result::SUCCESS {
            return;
        }
        match collect(count, |n, p| unsafe { call(gpu, std::ptr::null(), n, p) }) {
            Ok(items) => {
                ext.device_extension_count = items.len() as u32;
                ext.device_extensions_queried = true;
                for item in items {
                    match &*text(&item.extension_name) {
                        "VK_KHR_swapchain" => ext.khr_swapchain = true,
                        "VK_EXT_display_control" => ext.ext_display_control = true,
                        "VK_EXT_image_drm_format_modifier" => {
                            ext.ext_image_drm_format_modifier = true
                        }
                        "VK_EXT_physical_device_drm" => ext.ext_physical_device_drm = true,
                        "VK_KHR_external_semaphore_fd" => ext.khr_external_semaphore_fd = true,
                        "VK_KHR_external_memory_fd" => ext.khr_external_memory_fd = true,
                        "VK_EXT_external_memory_dma_buf" => ext.ext_external_memory_dma_buf = true,
                        "VK_EXT_robustness2" => ext.ext_robustness2 = true,
                        "VK_KHR_push_descriptor" => extra.push = true,
                        "VK_EXT_descriptor_buffer" => extra.buffer = true,
                        "VK_EXT_depth_clip_enable" => extra.depth_clip = true,
                        "VK_EXT_descriptor_heap" => extra.heap = true,
                        "VK_KHR_maintenance5" => extra.maintenance5 = true,
                        "VK_KHR_maintenance6" => extra.maintenance6 = true,
                        "VK_KHR_present_wait" => ext.khr_present_wait = true,
                        _ => (),
                    }
                }
                return;
            }
            Err(rc) => {
                ext.device_extensions_enum_result = rc.as_raw();
                if rc != vk::Result::INCOMPLETE {
                    return;
                }
            }
        }
    }
}

fn inspect_modifiers(instance: &Instance, gpu: vk::PhysicalDevice) -> FricoUbwcProbe {
    let mut list = vk::DrmFormatModifierPropertiesListEXT::default();
    let mut props = vk::FormatProperties2::default().push_next(&mut list);
    unsafe {
        instance.get_physical_device_format_properties2(gpu, vk::Format::B8G8R8A8_UNORM, &mut props)
    };
    let mut report = FricoUbwcProbe {
        queried: true,
        modifier_count: list.drm_format_modifier_count,
        ..Default::default()
    };
    if report.modifier_count == 0 {
        return report;
    }
    if let Ok(mut mods) = allocate(report.modifier_count) {
        let mut list = vk::DrmFormatModifierPropertiesListEXT::default()
            .drm_format_modifier_properties(&mut mods);
        let mut props = vk::FormatProperties2::default().push_next(&mut list);
        unsafe {
            instance.get_physical_device_format_properties2(
                gpu,
                vk::Format::B8G8R8A8_UNORM,
                &mut props,
            )
        };
        let count = list.drm_format_modifier_count;
        let compressed = unsafe { gfx_qcom_compressed_modifier() };
        for m in mods
            .into_iter()
            .take(count as usize)
            .filter(|m| m.drm_format_modifier == compressed)
        {
            report.qcom_compressed_present = true;
            report.qcom_compressed_color_attachment = m
                .drm_format_modifier_tiling_features
                .contains(vk::FormatFeatureFlags::COLOR_ATTACHMENT);
            report.qcom_compressed_storage_supported = m
                .drm_format_modifier_tiling_features
                .contains(vk::FormatFeatureFlags::STORAGE_IMAGE);
        }
    }
    report
}

fn inspect_device(
    instance: &Instance,
    gpu: vk::PhysicalDevice,
    index: u32,
    ext: FricoVkExtensionFlags,
) -> (FricoVkDeviceInfo, Extensions) {
    let mut driver = vk::PhysicalDeviceDriverProperties::default();
    let mut props = vk::PhysicalDeviceProperties2::default().push_next(&mut driver);
    unsafe { instance.get_physical_device_properties2(gpu, &mut props) };
    let props = props.properties;
    let mut info = FricoVkDeviceInfo {
        device_index: index,
        api_version: props.api_version,
        driver_version: props.driver_version,
        vendor_id: props.vendor_id,
        device_id: props.device_id,
        device_type: props.device_type.as_raw() as u32,
        driver_id: driver.driver_id.as_raw() as u32,
        max_image_dimension_2d: props.limits.max_image_dimension2_d,
        ext,
        ..Default::default()
    };
    put(&mut info.device_name, &text(&props.device_name));
    put(&mut info.driver_name, &text(&driver.driver_name));
    put(&mut info.driver_info, &text(&driver.driver_info));
    if props.api_version >= vk::API_VERSION_1_2 {
        let mut v12 = vk::PhysicalDeviceVulkan12Features::default();
        let mut features = vk::PhysicalDeviceFeatures2::default().push_next(&mut v12);
        unsafe { instance.get_physical_device_features2(gpu, &mut features) };
        info.has_timeline_semaphore = v12.timeline_semaphore == vk::TRUE;
        info.has_storage_buffer_8bit_access = v12.storage_buffer8_bit_access == vk::TRUE;
    }
    let queue = unsafe { instance.get_physical_device_queue_family_properties(gpu) };
    if let Some((i, q)) = queue
        .iter()
        .enumerate()
        .find(|(_, q)| q.queue_flags.contains(vk::QueueFlags::GRAPHICS))
    {
        info.has_graphics_queue = true;
        info.graphics_queue_family = i as u32;
        info.graphics_queue_count = q.queue_count;
        info.graphics_queue_has_compute = q.queue_flags.contains(vk::QueueFlags::COMPUTE);
    }
    let mut extra = Extensions {
        push_bytes: props.limits.max_push_constants_size,
        graphics_compute: dxvk::graphics_compute(&queue),
        ..Default::default()
    };
    device_extensions(instance, gpu, &mut info.ext, &mut extra);
    if info.ext.ext_image_drm_format_modifier {
        info.ubwc_bgra8 = inspect_modifiers(instance, gpu);
    }
    info.path_class = policy::classify(&info);
    info.direct_display_extensions_ready = policy::direct_display(&info.ext);
    (info, extra)
}

fn display(
    loader: &Loader,
    instance: &Instance,
    gpu: vk::PhysicalDevice,
    out: &mut FricoDisplayModeList,
) {
    let handle = instance.handle();
    if !loader.has(handle, c"vkGetPhysicalDeviceDisplayPropertiesKHR")
        || !loader.has(handle, c"vkGetDisplayModePropertiesKHR")
    {
        return;
    }
    let query = ash::khr::display::Instance::new(&loader.entry, instance);
    let Ok(displays) = (unsafe { query.get_physical_device_display_properties(gpu) }) else {
        return;
    };
    let Some(chosen) = displays
        .iter()
        .find(|d| {
            d.physical_resolution.width == FRICO_PICO4_SURFACE_WIDTH
                && d.physical_resolution.height == FRICO_PICO4_SURFACE_HEIGHT
        })
        .or_else(|| displays.first())
    else {
        return;
    };
    *out = FricoDisplayModeList {
        populated: true,
        mm_width: chosen.physical_dimensions.width,
        mm_height: chosen.physical_dimensions.height,
        ..Default::default()
    };
    put(&mut out.source, "vk_khr_display");
    put(&mut out.connection_status, "connected");
    let name = if chosen.display_name.is_null() {
        c"vk-display-0"
    } else {
        unsafe { CStr::from_ptr(chosen.display_name) }
    };
    put(&mut out.connector_name, &name.to_string_lossy());
    if let Ok(modes) = unsafe { query.get_display_mode_properties(gpu, chosen.display) } {
        for (i, (m, slot)) in modes.iter().zip(&mut out.modes).enumerate() {
            slot.hdisplay = m.parameters.visible_region.width;
            slot.vdisplay = m.parameters.visible_region.height;
            slot.refresh_mhz = m.parameters.refresh_rate;
            slot.preferred = i == 0;
            put(
                &mut slot.name,
                &format!(
                    "{}x{}@{:.3}",
                    slot.hdisplay,
                    slot.vdisplay,
                    f64::from(slot.refresh_mhz) / 1000.0
                ),
            );
            out.mode_count += 1;
        }
    }
}

unsafe extern "C" {
    fn gfx_qcom_compressed_modifier() -> u64;
    fn gfx_negotiate_icd(probe: *mut FricoIcdProbe);
}

fn probe_icd(out: &mut FricoIcdProbe) {
    *out = FricoIcdProbe::default();
    let Some(path) = std::env::var_os("VK_DRIVER_FILES")
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var_os("VK_ICD_FILENAMES").filter(|s| !s.is_empty()))
    else {
        return;
    };
    let path = path.to_string_lossy();
    out.attempted = true;
    put(&mut out.manifest_path, &path);
    if path.contains(':') {
        put(
            &mut out.error,
            "multiple ICD paths in VK_DRIVER_FILES/VK_ICD_FILENAMES; single-manifest probe skipped",
        );
        return;
    }
    let path = text(&out.manifest_path);
    let Ok(file) = File::open(&*path) else {
        put(
            &mut out.error,
            &format!("failed to open ICD manifest '{}'", prefix(&path, 180)),
        );
        return;
    };
    let manifest: serde_json::Value = serde_json::from_reader(file.take(16383)).unwrap_or_default();
    let data = manifest.get("ICD").unwrap_or(&manifest);
    let Some(raw) = data
        .get("library_path")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
    else {
        put(&mut out.error, "ICD manifest missing library_path");
        return;
    };
    put(
        &mut out.api_version,
        data.get("api_version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default(),
    );
    if !raw.starts_with('/') && raw.contains('/') {
        if let Some((parent, _)) = path.rsplit_once('/') {
            put(
                &mut out.library_path,
                &format!("{}/{}", prefix(parent, 120), prefix(raw, 120)),
            );
        } else {
            put(&mut out.library_path, raw);
        }
    } else {
        put(&mut out.library_path, raw);
    }
    out.manifest_ok = true;
    // The C adapter uses the installed Khronos ICD header, not a copied ABI definition.
    unsafe { gfx_negotiate_icd(out) };
}

pub fn run(cfg: &FricoGfxConfig, report: &mut FricoGfxReport) -> bool {
    report.selected_device_index = -1;
    report.vulkan_loaded = false;
    report.vk_create_instance_result = 0;
    report.vk_enum_devices_result = 0;
    match run_inner(cfg, report, None) {
        Ok(()) => true,
        Err(error) => {
            put(&mut report.error, &error);
            probe_icd(&mut report.icd_probe);
            false
        }
    }
}

fn run_inner(
    cfg: &FricoGfxConfig,
    report: &mut FricoGfxReport,
    mut probe: Option<&mut Probe>,
) -> Result<(), String> {
    let loader = Loader::open()?;
    let api = if let Some(p) = probe.as_deref_mut() {
        p.instance_api(&loader.entry)?
    } else {
        vk::API_VERSION_1_2
    };
    let flags = instance_extensions(&loader.entry).unwrap_or_default();
    let with_display = cfg.probe_vk_display
        && matches!(cfg.mode, FRICO_RUN_MODE_HARDWARE | FRICO_RUN_MODE_GPU_ONLY)
        && flags.khr_surface
        && flags.khr_display;
    let names = [
        ash::khr::surface::NAME.as_ptr(),
        ash::khr::display::NAME.as_ptr(),
    ];
    let app = vk::ApplicationInfo::default()
        .application_name(c"frico-gfx-check")
        .application_version(vk::make_api_version(0, 0, 1, 0))
        .api_version(api);
    let create = vk::InstanceCreateInfo::default()
        .application_info(&app)
        .enabled_extension_names(if with_display { &names } else { &[] });
    let instance = unsafe { loader.entry.create_instance(&create, None) }.map_err(|rc| {
        report.vk_create_instance_result = rc.as_raw();
        format!("vkCreateInstance failed: VkResult={}", rc.as_raw())
    })?;
    let handle = instance.handle();
    if !loader.has(handle, c"vkDestroyInstance") {
        std::mem::forget(loader);
        return Err("Vulkan instance missing vkDestroyInstance".into());
    }
    let instance = LiveInstance(instance);
    for &symbol in &INSTANCE_CALLS[1..] {
        if !loader.has(handle, symbol) {
            return Err(format!(
                "Vulkan instance missing {}",
                symbol.to_string_lossy()
            ));
        }
    }
    let instance_ref = &instance.0;
    report.vulkan_loaded = true;
    let get = instance_ref.fp_v1_0().enumerate_physical_devices;
    let mut count = 0;
    let rc = unsafe { get(handle, &mut count, std::ptr::null_mut()) };
    report.vk_enum_devices_result = rc.as_raw();
    if count == 0
        && matches!(
            rc,
            vk::Result::SUCCESS | vk::Result::ERROR_INITIALIZATION_FAILED
        )
    {
        report.enumerated_device_count = 0;
        if probe.is_some() {
            return Err(format!("no Vulkan devices: VkResult={}", rc.as_raw()));
        }
        drop(instance);
        drop(loader);
        probe_icd(&mut report.icd_probe);
        return Ok(());
    }
    if rc != vk::Result::SUCCESS {
        report.vulkan_loaded = false;
        return Err(format!(
            "vkEnumeratePhysicalDevices failed: VkResult={} (count={count})",
            rc.as_raw()
        ));
    }
    let gpus = collect(count, |n, p| unsafe { get(handle, n, p) }).map_err(|rc| {
        report.vulkan_loaded = false;
        report.vk_enum_devices_result = rc.as_raw();
        format!("vkEnumeratePhysicalDevices failed: {}", rc.as_raw())
    })?;
    let count = gpus.len().min(report.devices.len());
    report.enumerated_device_count = count as u32;
    let mut selected = None;
    for (i, (dev, gpu)) in report
        .devices
        .iter_mut()
        .zip(gpus.iter().copied())
        .enumerate()
    {
        let (info, extra) = inspect_device(instance_ref, gpu, i as u32, flags);
        *dev = info;
        select_first(&mut selected, cfg.mode, dev, extra);
    }
    if let Some((i, extra)) = selected {
        let dev = &report.devices[i];
        report.selected_device_index = i as i32;
        if let Some(p) = probe {
            (p.inspect)(p, instance_ref, gpus[i], dev, extra);
            return Ok(());
        }
        if with_display && !report.display_input.populated {
            display(&loader, instance_ref, gpus[i], &mut report.display_input);
        }
        if render::run(instance_ref, gpus[i], dev, cfg, &mut report.render) {
            std::mem::forget(instance);
            std::mem::forget(loader);
        }
    }
    Ok(())
}

fn select_first(
    selected: &mut Option<(usize, Extensions)>,
    mode: FricoRunMode,
    dev: &FricoVkDeviceInfo,
    extra: Extensions,
) {
    if selected.is_none() && policy::path_allowed(mode, dev.path_class) {
        *selected = Some((dev.device_index as usize, extra));
    }
}

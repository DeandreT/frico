// SPDX-License-Identifier: MIT
//! Enumeration only. Never create a device, acquire a display or render.
use super::*;

const MANIFEST: &str = "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json";
const DRIVER: &str = "/usr/lib/libvulkan_freedreno.so";

fn provider() -> Result<(), &'static str> {
    let file = File::open(MANIFEST).map_err(|_| "manifest")?;
    let json: serde_json::Value =
        serde_json::from_reader(file.take(16384)).map_err(|_| "manifest")?;
    let icd = &json["ICD"];
    if icd["library_path"] != DRIVER
        || icd["library_arch"] != "64"
        || !icd["api_version"].is_string()
        || json["file_format_version"] != "1.0.1"
    {
        return Err("manifest");
    }
    let mut probe = FricoIcdProbe::default();
    put(&mut probe.library_path, DRIVER);
    // SAFETY: only the fixed system ICD is passed to the existing C adapter.
    unsafe { gfx_negotiate_icd(&mut probe) };
    if !probe.dlopen_ok {
        return Err("imports");
    }
    if !(probe.negotiate_ok && probe.has_get_instance_proc_addr && probe.has_create_instance) {
        return Err("negotiation");
    }
    Ok(())
}

fn bits(values: &[bool]) -> String {
    values.iter().map(|&v| if v { '1' } else { '0' }).collect()
}

fn extensions(e: &FricoVkExtensionFlags) -> String {
    let mut out = bits(&[
        e.khr_surface,
        e.khr_display,
        e.ext_direct_mode_display,
        e.ext_acquire_drm_display,
    ]);
    if e.device_extensions_queried {
        out += &bits(&[
            e.khr_swapchain,
            e.ext_display_control,
            e.ext_image_drm_format_modifier,
            e.ext_physical_device_drm,
            e.khr_external_semaphore_fd,
            e.khr_external_memory_fd,
        ]);
    } else {
        out += "??????";
    }
    out
}

fn modes(loader: &Loader, instance: &Instance, gpu: vk::PhysicalDevice) -> Option<String> {
    if !loader.has(
        instance.handle(),
        c"vkGetPhysicalDeviceDisplayPropertiesKHR",
    ) || !loader.has(instance.handle(), c"vkGetDisplayModePropertiesKHR")
    {
        return None;
    }
    let query = ash::khr::display::Instance::new(&loader.entry, instance);
    let displays = unsafe { query.get_physical_device_display_properties(gpu) }.ok()?;
    if displays.is_empty() {
        return Some("0??".into());
    }
    let mut found = [true, false, false];
    for display in displays {
        let list = unsafe { query.get_display_mode_properties(gpu, display.display) }.ok()?;
        for m in list {
            let mode = FricoDisplayMode {
                hdisplay: m.parameters.visible_region.width,
                vdisplay: m.parameters.visible_region.height,
                refresh_mhz: m.parameters.refresh_rate,
                ..Default::default()
            };
            found[1] |= policy::mode_matches(&mode, 72).0;
            found[2] |= policy::mode_matches(&mode, 90).0;
        }
    }
    Some(bits(&found))
}

fn observe() -> Result<String, &'static str> {
    provider()?;
    let loader = Loader::open().map_err(|_| "loader")?;
    let flags = instance_extensions(&loader.entry).ok_or("extensions")?;
    let names = [
        ash::khr::surface::NAME.as_ptr(),
        ash::khr::display::NAME.as_ptr(),
    ];
    let display = flags.khr_surface && flags.khr_display;
    let app = vk::ApplicationInfo::default().api_version(vk::API_VERSION_1_2);
    let create = vk::InstanceCreateInfo::default()
        .application_info(&app)
        .enabled_extension_names(if display { &names } else { &[] });
    let instance =
        unsafe { loader.entry.create_instance(&create, None) }.map_err(|_| "instance")?;
    if !loader.has(instance.handle(), c"vkDestroyInstance") {
        return Err("loader");
    }
    let live = LiveInstance(instance);
    let instance = &live.0;
    if INSTANCE_CALLS
        .iter()
        .any(|name| !loader.has(instance.handle(), name))
    {
        return Err("loader");
    }
    let devices = unsafe { instance.enumerate_physical_devices() };
    let devices = match devices {
        Ok(devices) if !devices.is_empty() => devices,
        Ok(_) => return Ok(format!("empty {}???", extensions(&flags))),
        Err(_) => return Ok(format!("enumeration {}???", extensions(&flags))),
    };
    for (index, gpu) in devices.into_iter().enumerate() {
        let (dev, _) = inspect_device(instance, gpu, index as u32, flags);
        if dev.path_class == FRICO_PATH_HARDWARE_TURNIP_A650 {
            let panel = display.then(|| modes(&loader, instance, gpu)).flatten();
            return Ok(format!(
                "a650 {}{}",
                extensions(&dev.ext),
                panel.as_deref().unwrap_or("???")
            ));
        }
    }
    Ok(format!("other {}???", extensions(&flags)))
}

pub fn turnip_status() -> String {
    observe().unwrap_or_else(|stage| format!("{stage} ?????????????"))
}

#[test]
fn incomplete_device_query_is_unknown() {
    let mut e = FricoVkExtensionFlags {
        khr_display: true,
        ..Default::default()
    };
    assert_eq!(extensions(&e), "0100??????");
    e.device_extensions_queried = true;
    e.khr_swapchain = true;
    assert_eq!(extensions(&e), "0100100000");
}
